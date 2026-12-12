import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  base64url,
  calculateJwkThumbprint,
  CryptoKey,
  FlattenedEncrypt,
  FlattenedJWE,
  flattenedDecrypt,
  importJWK,
} from 'jose';
import { z } from 'zod';
import { Environment } from '../../config/environment.js';
import { KeyProviderService } from '../keys/key-provider.service.js';
import { invalidEncryptedRequest } from '../secure-channel.errors.js';
import {
  messagePayloadSchema,
  publicJwkSchema,
  SecureRequestEnvelope,
} from '../secure-channel.schemas.js';
import {
  MessagePayload,
  MessageReceipt,
  SECURE_CHANNEL_PROTOCOL_VERSION,
  StoredChallenge,
} from '../secure-channel.types.js';
import {
  bytesEqual,
  createRequestAad,
  createResponseAad,
  ResponseAadContext,
} from './request-context.js';

const protectedHeaderSchema = z
  .object({
    alg: z.literal('ECDH-ES'),
    enc: z.literal('A256GCM'),
    kid: z.string().min(1),
    v: z.literal(SECURE_CHANNEL_PROTOCOL_VERSION),
    epk: publicJwkSchema,
  })
  .strict();

export interface DecryptedRequest {
  payload: MessagePayload;
  responseKey: CryptoKey;
  responseKid: string;
  responseContext: ResponseAadContext;
}

@Injectable()
export class JweCodecService {
  constructor(
    private readonly keys: KeyProviderService,
    private readonly config: ConfigService<Environment, true>,
  ) {}

  readRequestKeyId(envelope: SecureRequestEnvelope): string {
    try {
      return protectedHeaderSchema.parse(this.decodeHeader(envelope)).kid;
    } catch {
      throw invalidEncryptedRequest();
    }
  }

  async decryptRequest(
    envelope: SecureRequestEnvelope,
    challenge: StoredChallenge,
  ): Promise<DecryptedRequest> {
    try {
      const header = protectedHeaderSchema.parse(this.decodeHeader(envelope));
      if (header.kid !== challenge.record.kid) {
        throw new Error('Unexpected key ID');
      }

      const responseKid = await calculateJwkThumbprint(
        envelope.responseKey,
        'sha256',
      );
      const expectedAad = createRequestAad({
        audience: challenge.record.audience,
        nonce: envelope.nonce,
        requestId: envelope.requestId,
        serverKid: challenge.record.kid,
        responseKeyThumbprint: responseKid,
      });
      const result = await flattenedDecrypt(
        envelope.jwe,
        this.keys.getPrivateKey(header.kid),
        {
          keyManagementAlgorithms: ['ECDH-ES'],
          contentEncryptionAlgorithms: ['A256GCM'],
          maxDecompressedLength: 0,
        },
      );

      protectedHeaderSchema.parse(result.protectedHeader);
      if (
        result.sharedUnprotectedHeader ||
        result.unprotectedHeader ||
        !bytesEqual(result.additionalAuthenticatedData, expectedAad) ||
        result.plaintext.length >
          this.config.getOrThrow('SECURE_CHANNEL_MAX_PLAINTEXT_BYTES')
      ) {
        throw new Error('Invalid authenticated request context');
      }

      const payload = messagePayloadSchema.parse(
        JSON.parse(new TextDecoder().decode(result.plaintext)),
      );
      const responseKey = await importJWK(
        {
          ...envelope.responseKey,
          alg: 'ECDH-ES',
          use: 'enc',
        },
        'ECDH-ES',
        { extractable: false },
      );

      return {
        payload,
        responseKey,
        responseKid,
        responseContext: {
          audience: challenge.record.audience,
          nonce: envelope.nonce,
          requestId: envelope.requestId,
        },
      };
    } catch {
      throw invalidEncryptedRequest();
    }
  }

  async encryptResponse(
    receipt: MessageReceipt,
    request: DecryptedRequest,
  ): Promise<FlattenedJWE> {
    return new FlattenedEncrypt(
      new TextEncoder().encode(JSON.stringify(receipt)),
    )
      .setProtectedHeader({
        alg: 'ECDH-ES',
        enc: 'A256GCM',
        kid: request.responseKid,
        v: SECURE_CHANNEL_PROTOCOL_VERSION,
      })
      .setAdditionalAuthenticatedData(
        createResponseAad(request.responseContext),
      )
      .encrypt(request.responseKey);
  }

  private decodeHeader(envelope: SecureRequestEnvelope) {
    const decoded = base64url.decode(envelope.jwe.protected);
    return JSON.parse(new TextDecoder().decode(decoded)) as unknown;
  }
}
