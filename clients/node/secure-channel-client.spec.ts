import { ConfigService } from '@nestjs/config';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { Environment } from '../../src/config/environment.js';
import { JweCodecService } from '../../src/secure-channel/crypto/jwe-codec.service.js';
import { KeyProviderService } from '../../src/secure-channel/keys/key-provider.service.js';
import {
  ChallengeResponse,
  StoredChallenge,
} from '../../src/secure-channel/secure-channel.types.js';
import {
  generateTestKey,
  TestKey,
} from '../../test/helpers/secure-channel-test-keys.js';
import { SecureChannelClient } from './secure-channel-client.js';

function configFor(key: TestKey) {
  const values: Record<string, string | number> = {
    SECURE_CHANNEL_PRIVATE_KEYS_JSON: JSON.stringify([key.jwk]),
    SECURE_CHANNEL_ACTIVE_KID: key.kid,
    SECURE_CHANNEL_MAX_PLAINTEXT_BYTES: 16_384,
  };
  return {
    getOrThrow: (name: string) => values[name],
  } as unknown as ConfigService<Environment, true>;
}

function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === 'string') return input;
  return input instanceof URL ? input.href : input.url;
}

function requestBody(init?: RequestInit): string {
  if (typeof init?.body !== 'string') throw new Error('Expected a string body');
  return init.body;
}

describe('SecureChannelClient', () => {
  let key: TestKey;
  let provider: KeyProviderService;
  let codec: JweCodecService;
  let challenge: ChallengeResponse;
  let stored: StoredChallenge;

  beforeEach(async () => {
    key = await generateTestKey();
    provider = new KeyProviderService(configFor(key));
    await provider.onModuleInit();
    codec = new JweCodecService(provider, configFor(key));
    const issuedAt = Date.now();
    challenge = {
      nonce: 'A'.repeat(43),
      expiresAt: issuedAt + 60_000,
      kid: key.kid,
      audience: 'nest-secure-channel',
      alg: 'ECDH-ES',
      enc: 'A256GCM',
    };
    const record = {
      kid: key.kid,
      audience: challenge.audience,
      method: 'POST' as const,
      path: '/v1/secure-channel/messages' as const,
      issuedAt,
      expiresAt: challenge.expiresAt,
    };
    stored = { key: 'key', raw: JSON.stringify(record), record };
  });

  it('rejects insecure non-loopback URLs', () => {
    expect(
      () =>
        new SecureChannelClient({
          baseUrl: 'http://example.com',
          allowInsecureHttp: true,
        }),
    ).toThrow('HTTPS is required');
  });

  it('encrypts a request and authenticates the encrypted response', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const path = new URL(requestUrl(input)).pathname;
      if (path === '/v1/secure-channel/keys') {
        return Response.json(provider.getJwks());
      }
      if (path === '/v1/secure-channel/challenges') {
        return Response.json(challenge);
      }
      const body = JSON.parse(requestBody(init));
      const request = await codec.decryptRequest(body, stored);
      const response = await codec.encryptResponse(
        { accepted: true, receivedAt: new Date().toISOString() },
        request,
      );
      expect(requestBody(init)).not.toContain('sensitive payload');
      return Response.json(response);
    });
    const client = new SecureChannelClient({
      baseUrl: 'https://example.com',
      fetch: fetchMock,
    });

    await expect(
      client.sendMessage('sensitive payload'),
    ).resolves.toMatchObject({
      accepted: true,
    });
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it('does not retry a rejected encrypted request', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const path = new URL(requestUrl(input)).pathname;
      if (path === '/v1/secure-channel/keys') {
        return Response.json(provider.getJwks());
      }
      if (path === '/v1/secure-channel/challenges') {
        return Response.json(challenge);
      }
      return Response.json({ status: 400 }, { status: 400 });
    });
    const client = new SecureChannelClient({
      baseUrl: 'https://example.com',
      fetch: fetchMock,
    });

    await expect(client.sendMessage('secret')).rejects.toThrow('status 400');
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });
});
