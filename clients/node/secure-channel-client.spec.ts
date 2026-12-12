/*
 * 用途：验证客户端的 HTTPS 限制、三次请求安全交换，以及已提交消息被拒绝后不会自动重试。
 * Purpose: Verify client HTTPS restrictions, the three-request secure exchange, and no automatic retry after a submitted message is rejected.
 * 运行位置：Vitest 单元测试进程，使用真实测试 JWE 和内存 fetch mock，不启动 HTTP 端口。
 * Runtime: The Vitest unit-test process with real test JWE and an in-memory fetch mock; no HTTP port is opened.
 */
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

/**
 * 为服务端编解码协作者创建最小配置替身。
 * Create a minimal configuration double for the server codec collaborators.
 * @param key 当前测试密钥。/ Current test key.
 * @returns 可被密钥和 JWE 服务读取的配置。/ Configuration readable by key and JWE services.
 */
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

/**
 * 统一提取 fetch 不同输入形式的 URL，便于 mock 按路径分发。
 * Normalize URLs from different fetch input forms so the mock can dispatch by path.
 * @param input fetch 收到的字符串、URL 或 Request。/ String, URL, or Request passed to fetch.
 * @returns 可用于 new URL 的完整地址。/ Absolute address suitable for new URL.
 */
function requestUrl(input: RequestInfo | URL): string {
  if (typeof input === 'string') return input;
  return input instanceof URL ? input.href : input.url;
}

/**
 * 提取并检查 JSON 字符串请求体。
 * Extract and assert a JSON string request body.
 * @param init fetch 调用的可选初始化参数。/ Optional fetch initialization parameters.
 * @returns 发送给服务端的原始 JSON 字符串。/ Raw JSON string sent to the server.
 * @throws 请求体不是字符串时抛出测试错误。/ Throws a test error when the body is not a string.
 */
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

  // 准备真实密钥和合法 challenge，让 fetch mock 能执行与服务端一致的 JWE 校验。
  // Prepare real keys and a valid challenge so the fetch mock can perform the same JWE checks as the server.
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
