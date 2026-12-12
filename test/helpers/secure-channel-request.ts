import { randomBytes } from 'node:crypto';
import {
  calculateJwkThumbprint,
  CryptoKey,
  exportJWK,
  FlattenedEncrypt,
  generateKeyPair,
  importJWK,
  JWK,
} from 'jose';
import { createRequestAad } from '../../src/secure-channel/crypto/request-context.js';
import {
  secureEnvelopeSchema,
  SecureRequestEnvelope,
} from '../../src/secure-channel/secure-channel.schemas.js';
import {
  ChallengeResponse,
  SECURE_CHANNEL_PROTOCOL_VERSION,
} from '../../src/secure-channel/secure-channel.types.js';

export interface EncryptedTestRequest {
  envelope: SecureRequestEnvelope;
  responsePrivateKey: CryptoKey;
  responseKid: string;
}

export async function createEncryptedRequest(
  serverJwk: JWK,
  challenge: ChallengeResponse,
  message = 'sensitive payload',
): Promise<EncryptedTestRequest> {
  const serverKey = await importJWK(serverJwk, 'ECDH-ES');
  const responsePair = await generateKeyPair('ECDH-ES', {
    crv: 'P-256',
    extractable: true,
  });
  const responseKey = await exportJWK(responsePair.publicKey);
  const responseKid = await calculateJwkThumbprint(responseKey, 'sha256');
  const requestId = randomBytes(16).toString('base64url');
  const aad = createRequestAad({
    audience: challenge.audience,
    nonce: challenge.nonce,
    requestId,
    serverKid: challenge.kid,
    responseKeyThumbprint: responseKid,
  });
  const jwe = await new FlattenedEncrypt(
    new TextEncoder().encode(JSON.stringify({ message })),
  )
    .setProtectedHeader({
      alg: 'ECDH-ES',
      enc: 'A256GCM',
      kid: challenge.kid,
      v: SECURE_CHANNEL_PROTOCOL_VERSION,
    })
    .setAdditionalAuthenticatedData(aad)
    .encrypt(serverKey);
  const envelope = secureEnvelopeSchema.parse({
    nonce: challenge.nonce,
    requestId,
    responseKey,
    jwe,
  });

  return { envelope, responsePrivateKey: responsePair.privateKey, responseKid };
}
