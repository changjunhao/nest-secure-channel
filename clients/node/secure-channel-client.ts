import { randomBytes } from 'node:crypto';
import {
  calculateJwkThumbprint,
  exportJWK,
  FlattenedEncrypt,
  flattenedDecrypt,
  generateKeyPair,
  importJWK,
  JSONWebKeySet,
} from 'jose';
import {
  bytesEqual,
  createRequestAad,
  createResponseAad,
} from '../../src/secure-channel/crypto/request-context.js';
import {
  challengeResponseSchema,
  flattenedJweSchema,
  jwksSchema,
  messageReceiptSchema,
  secureEnvelopeSchema,
} from '../../src/secure-channel/secure-channel.schemas.js';
import {
  MessageReceipt,
  SECURE_CHANNEL_PROTOCOL_VERSION,
} from '../../src/secure-channel/secure-channel.types.js';

export interface SecureChannelClientOptions {
  baseUrl: string;
  allowInsecureHttp?: boolean;
  fetch?: typeof fetch;
  jwksCacheTtlMs?: number;
  requestTimeoutMs?: number;
}

export class SecureChannelClient {
  private readonly baseUrl: URL;
  private readonly fetchImpl: typeof fetch;
  private readonly jwksCacheTtlMs: number;
  private readonly requestTimeoutMs: number;
  private cachedJwks?: { value: JSONWebKeySet; expiresAt: number };

  constructor(options: SecureChannelClientOptions) {
    this.baseUrl = new URL(options.baseUrl);
    const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(
      this.baseUrl.hostname,
    );
    if (
      this.baseUrl.protocol !== 'https:' &&
      !(
        this.baseUrl.protocol === 'http:' &&
        options.allowInsecureHttp &&
        loopback
      )
    ) {
      throw new Error(
        'HTTPS is required except for explicit loopback development',
      );
    }
    this.fetchImpl = options.fetch ?? fetch;
    this.jwksCacheTtlMs = options.jwksCacheTtlMs ?? 60_000;
    this.requestTimeoutMs = options.requestTimeoutMs ?? 5_000;
  }

  async sendMessage(message: string): Promise<MessageReceipt> {
    let jwks = await this.getJwks();
    const challenge = challengeResponseSchema.parse(
      await this.requestJson('/v1/secure-channel/challenges', {
        method: 'POST',
        body: JSON.stringify({}),
      }),
    );
    if (challenge.expiresAt <= Date.now()) {
      throw new Error('Received an expired challenge');
    }

    let serverJwk = jwks.keys.find(({ kid }) => kid === challenge.kid);
    if (!serverJwk) {
      jwks = await this.getJwks(true);
      serverJwk = jwks.keys.find(({ kid }) => kid === challenge.kid);
    }
    if (!serverJwk) {
      throw new Error('Challenge references an unknown server key');
    }

    const responsePair = await generateKeyPair('ECDH-ES', { crv: 'P-256' });
    const responseJwk = await exportJWK(responsePair.publicKey);
    const responseKid = await calculateJwkThumbprint(responseJwk, 'sha256');
    const requestId = randomBytes(16).toString('base64url');
    const aad = createRequestAad({
      audience: challenge.audience,
      nonce: challenge.nonce,
      requestId,
      serverKid: challenge.kid,
      responseKeyThumbprint: responseKid,
    });
    const serverKey = await importJWK(serverJwk, 'ECDH-ES');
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
      responseKey: responseJwk,
      jwe,
    });
    const responseBody = flattenedJweSchema.parse(
      await this.requestJson('/v1/secure-channel/messages', {
        method: 'POST',
        body: JSON.stringify(envelope),
      }),
    );
    const decrypted = await flattenedDecrypt(
      responseBody,
      responsePair.privateKey,
      {
        keyManagementAlgorithms: ['ECDH-ES'],
        contentEncryptionAlgorithms: ['A256GCM'],
        maxDecompressedLength: 0,
      },
    );
    const header = decrypted.protectedHeader;
    if (
      header?.alg !== 'ECDH-ES' ||
      header.enc !== 'A256GCM' ||
      header.kid !== responseKid ||
      header.v !== SECURE_CHANNEL_PROTOCOL_VERSION ||
      header.crit ||
      header.zip ||
      decrypted.sharedUnprotectedHeader ||
      decrypted.unprotectedHeader ||
      !bytesEqual(
        decrypted.additionalAuthenticatedData,
        createResponseAad({
          audience: challenge.audience,
          nonce: challenge.nonce,
          requestId,
        }),
      )
    ) {
      throw new Error('Response authentication context is invalid');
    }

    return messageReceiptSchema.parse(
      JSON.parse(new TextDecoder().decode(decrypted.plaintext)),
    );
  }

  private async getJwks(force = false): Promise<JSONWebKeySet> {
    if (!force && this.cachedJwks && this.cachedJwks.expiresAt > Date.now()) {
      return this.cachedJwks.value;
    }
    const value = jwksSchema.parse(
      await this.requestJson('/v1/secure-channel/keys'),
    );
    this.cachedJwks = {
      value,
      expiresAt: Date.now() + this.jwksCacheTtlMs,
    };
    return value;
  }

  private async requestJson(
    path: string,
    init: { method?: string; body?: string } = {},
  ): Promise<unknown> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.requestTimeoutMs);
    try {
      const response = await this.fetchImpl(new URL(path, this.baseUrl), {
        ...init,
        headers: {
          accept: 'application/json, application/jose+json',
          'content-type': 'application/json',
        },
        signal: controller.signal,
      });
      if (!response.ok) {
        throw new Error(
          `Secure channel request failed with status ${response.status}`,
        );
      }
      return await response.json();
    } finally {
      clearTimeout(timeout);
    }
  }
}
