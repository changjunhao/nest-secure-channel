/*
 * 用途：验证客户端的 HTTPS 限制、签名请求头与原始 body 摘要、两跳请求、加密档请求体，以及错误码透出且不自动重试。
 * Purpose: Verify client HTTPS restrictions, signature headers and raw body digest, two-request flow, encrypted-tier bodies, error-code surfacing, and no automatic retry.
 * 运行位置：Vitest 单元测试进程，使用真实 HMAC/JWE 和内存 fetch mock，不启动 HTTP 端口。
 * Runtime: The Vitest unit-test process with real HMAC/JWE and an in-memory fetch mock; no HTTP port is opened.
 */
import { randomUUID } from 'node:crypto';
import { ConfigService } from '@nestjs/config';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { Environment } from '../../src/config/environment.js';
import { JweCodecService } from '../../src/secure-channel/crypto/jwe-codec.service.js';
import { KeyProviderService } from '../../src/secure-channel/keys/key-provider.service.js';
import {
  SIGNATURE_HEADERS,
  computeSignature,
  createSignatureBase,
  hashBody,
} from '../../src/secure-channel/signing/signature.js';
import {
  generateTestKey,
  generateTestSigningKey,
  TestKey,
  TestSigningKey,
} from '../../test/helpers/secure-channel-test-keys.js';
import {
  SecureChannelClient,
  SecureChannelRequestError,
} from './secure-channel-client.js';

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
 * 提取字符串请求体；无 body 时返回 undefined。
 * Extract a string request body; return undefined when there is no body.
 * @param init fetch 调用的可选初始化参数。/ Optional fetch initialization parameters.
 * @returns 发送给服务端的原始 JSON 字符串或 undefined。/ Raw JSON string sent to the server, or undefined.
 */
function requestBody(init?: RequestInit): string | undefined {
  if (init?.body === undefined || init.body === null) return undefined;
  if (typeof init.body !== 'string') throw new Error('Expected a string body');
  return init.body;
}

/**
 * 从 fetch 请求头中按小写键读取字符串值。
 * Read a string header value from fetch request headers using lowercase keys.
 */
function headerValue(init: RequestInit | undefined, name: string): string {
  const value = (init?.headers as Record<string, string> | undefined)?.[name];
  if (typeof value !== 'string') throw new Error(`Missing header ${name}`);
  return value;
}

describe('SecureChannelClient', () => {
  let key: TestKey;
  let provider: KeyProviderService;
  let codec: JweCodecService;
  let signingKey: TestSigningKey;

  // 准备真实服务端密钥、编解码器和签名密钥，让 fetch mock 能执行与服务端一致的校验。
  // Prepare real server keys, codec, and signing key so the fetch mock performs the same checks as the server.
  beforeEach(async () => {
    key = await generateTestKey();
    provider = new KeyProviderService(configFor(key));
    await provider.onModuleInit();
    codec = new JweCodecService(provider, configFor(key));
    signingKey = generateTestSigningKey();
  });

  /** 服务端发现文档响应。/ Server discovery response. */
  function discovery() {
    return {
      keys: provider.getJwks().keys,
      activeKid: provider.getActiveKid(),
      signingKids: [signingKey.kid],
      audience: 'nest-secure-channel',
      signatureVersion: 1,
    };
  }

  /**
   * 校验 mock 收到的签名头与原始 body 摘要。
   * Verify the signature headers and raw body digest received by the mock.
   */
  function expectValidSignature(
    init: RequestInit | undefined,
    method: string,
    target: string,
  ) {
    const body = requestBody(init);
    const timestamp = headerValue(init, SIGNATURE_HEADERS.timestamp);
    const nonce = headerValue(init, SIGNATURE_HEADERS.nonce);
    const kid = headerValue(init, SIGNATURE_HEADERS.kid);
    const signature = headerValue(init, SIGNATURE_HEADERS.signature);
    const base = createSignatureBase({
      audience: 'nest-secure-channel',
      kid,
      timestamp,
      nonce,
      method,
      target,
      bodyDigest: hashBody(
        body === undefined ? undefined : Buffer.from(body, 'utf8'),
      ),
    });
    expect(kid).toBe(signingKey.kid);
    expect(signature).toBe(
      computeSignature(Buffer.from(signingKey.secret, 'base64url'), base),
    );
  }

  it('rejects insecure non-loopback URLs and missing signing keys', () => {
    expect(
      () =>
        new SecureChannelClient({
          baseUrl: 'http://example.com',
          allowInsecureHttp: true,
          signingKeys: [signingKey],
        }),
    ).toThrow('HTTPS is required');

    expect(
      () =>
        new SecureChannelClient({
          baseUrl: 'https://example.com',
          signingKeys: [],
        }),
    ).toThrow('signing key');
  });

  it('sends a plaintext signed request and parses a plaintext response', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(requestUrl(input));
      if (url.pathname === '/v1/secure-channel/keys') {
        return Response.json(discovery());
      }
      expect(url.pathname).toBe('/v1/examples/messages');
      expect(init?.method).toBe('POST');
      expectValidSignature(init, 'POST', '/v1/examples/messages');
      const body = requestBody(init);
      const parsed = JSON.parse(body ?? '{}') as { message?: string };
      expect(parsed.message).toBeTruthy();
      return Response.json({
        accepted: true,
        receivedAt: new Date().toISOString(),
      });
    });
    const client = new SecureChannelClient({
      baseUrl: 'https://example.com',
      fetch: fetchMock,
      signingKeys: [signingKey],
    });

    await expect(
      client.sendMessage('plaintext payload'),
    ).resolves.toMatchObject({ accepted: true });
    // 一次发现文档 + 一次业务请求；发现文档随后可缓存。
    expect(fetchMock).toHaveBeenCalledTimes(2);
    await client.sendMessage('second plaintext payload');
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it('encrypts a sensitive request body and still signs the JWE bytes', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(requestUrl(input));
      if (url.pathname === '/v1/secure-channel/keys') {
        return Response.json(discovery());
      }
      expect(url.pathname).toBe('/v1/examples/login');
      expect(init?.method).toBe('POST');
      expectValidSignature(init, 'POST', '/v1/examples/login');
      const raw = requestBody(init);
      expect(raw).not.toContain('Life.like.summer.flowers');
      const payload = await codec.decryptRequest(JSON.parse(raw ?? '{}'));
      expect(payload).toEqual({
        action: 'login',
        email: 'demo@example.com',
        password: 'Life.like.summer.flowers',
      });
      return Response.json({
        action: 'login',
        accessToken: 'C'.repeat(43),
        tokenType: 'Bearer',
        expiresIn: 300,
      });
    });
    const client = new SecureChannelClient({
      baseUrl: 'https://example.com',
      fetch: fetchMock,
      signingKeys: [signingKey],
    });

    await expect(
      client.login('demo@example.com', 'Life.like.summer.flowers'),
    ).resolves.toMatchObject({ action: 'login', tokenType: 'Bearer' });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('surfaces stable problem codes and does not retry rejected requests', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      const url = new URL(requestUrl(input));
      if (url.pathname === '/v1/secure-channel/keys') {
        return Response.json(discovery());
      }
      return Response.json(
        {
          type: 'about:blank',
          title: 'Unauthorized',
          status: 401,
          code: 'SIGNATURE_INVALID',
          requestId: 'server-request-id',
        },
        { status: 401 },
      );
    });
    const client = new SecureChannelClient({
      baseUrl: 'https://example.com',
      fetch: fetchMock,
      signingKeys: [signingKey],
    });

    await expect(client.sendMessage('secret')).rejects.toMatchObject({
      status: 401,
      code: 'SIGNATURE_INVALID',
      requestId: 'server-request-id',
    });
    try {
      await client.sendMessage('secret');
    } catch (error) {
      expect(error).toBeInstanceOf(SecureChannelRequestError);
    }
    // 第一次调用为发现文档 + 请求共 2 次，第二次发现文档命中缓存只发请求 1 次；没有重试额外请求。
    expect(fetchMock.mock.calls.length).toBe(3);
  });

  it('creates an order with a signed body, Authorization header, and parsed response', async () => {
    const accessToken = 'C'.repeat(43);
    const idempotencyKey = randomUUID();
    const orderId = randomUUID();
    const createdAt = new Date().toISOString();
    const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(requestUrl(input));
      if (url.pathname === '/v1/secure-channel/keys') {
        return Response.json(discovery());
      }
      expect(url.pathname).toBe('/v1/examples/orders');
      expect(init?.method).toBe('POST');
      expectValidSignature(init, 'POST', '/v1/examples/orders');
      expect(headerValue(init, 'authorization')).toBe(`Bearer ${accessToken}`);
      expect(JSON.parse(requestBody(init) ?? '{}')).toEqual({
        action: 'create-order',
        idempotencyKey,
        amount: 12_900,
        currency: 'CNY',
      });
      return Response.json({
        action: 'create-order',
        orderId,
        amount: 12_900,
        currency: 'CNY',
        status: 'created',
        createdAt,
        idempotentReplay: false,
      });
    });
    const client = new SecureChannelClient({
      baseUrl: 'https://example.com',
      fetch: fetchMock,
      signingKeys: [signingKey],
    });

    await expect(
      client.createOrder({
        accessToken,
        idempotencyKey,
        amount: 12_900,
        currency: 'CNY',
      }),
    ).resolves.toMatchObject({
      action: 'create-order',
      orderId,
      idempotentReplay: false,
    });
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('accepts the default fetch implementation when none is provided', () => {
    expect(
      () =>
        new SecureChannelClient({
          baseUrl: 'https://example.com',
          signingKeys: [signingKey],
        }),
    ).not.toThrow();
  });

  it('rejects encrypted requests when discovery is missing the active key', async () => {
    const fetchMock = vi.fn<typeof fetch>(async (input) => {
      expect(new URL(requestUrl(input)).pathname).toBe(
        '/v1/secure-channel/keys',
      );
      return Response.json({ ...discovery(), activeKid: 'missing-kid' });
    });
    const client = new SecureChannelClient({
      baseUrl: 'https://example.com',
      fetch: fetchMock,
      signingKeys: [signingKey],
    });

    await expect(client.login('demo@example.com', 'pw')).rejects.toThrow(
      'Discovery document is missing the active key',
    );
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('rejects requests when no local signing key is accepted by the server', async () => {
    const fetchMock = vi.fn<typeof fetch>(async () =>
      Response.json({ ...discovery(), signingKids: ['other-kid'] }),
    );
    const client = new SecureChannelClient({
      baseUrl: 'https://example.com',
      fetch: fetchMock,
      signingKeys: [signingKey],
    });

    await expect(client.sendMessage('secret')).rejects.toThrow(
      'No configured signing key is accepted by the server',
    );
  });

  it('surfaces discovery HTTP failures with only the status code', async () => {
    const fetchMock = vi.fn<typeof fetch>(async () =>
      new Response('unavailable', { status: 503 }),
    );
    const client = new SecureChannelClient({
      baseUrl: 'https://example.com',
      fetch: fetchMock,
      signingKeys: [signingKey],
    });

    await expect(client.sendMessage('secret')).rejects.toMatchObject({
      status: 503,
      code: undefined,
      requestId: undefined,
    });
  });

  it('keeps only the status when error responses lack problem metadata', async () => {
    const nonJsonFetch = vi.fn<typeof fetch>(async (input) => {
      const url = new URL(requestUrl(input));
      if (url.pathname === '/v1/secure-channel/keys') {
        return Response.json(discovery());
      }
      return new Response('gateway failure', { status: 502 });
    });
    const nonJsonClient = new SecureChannelClient({
      baseUrl: 'https://example.com',
      fetch: nonJsonFetch,
      signingKeys: [signingKey],
    });
    await expect(nonJsonClient.sendMessage('secret')).rejects.toMatchObject({
      status: 502,
      code: undefined,
      requestId: undefined,
    });

    const jsonFetch = vi.fn<typeof fetch>(async (input) => {
      const url = new URL(requestUrl(input));
      if (url.pathname === '/v1/secure-channel/keys') {
        return Response.json(discovery());
      }
      return Response.json({ title: 'Bad Gateway' }, { status: 502 });
    });
    const jsonClient = new SecureChannelClient({
      baseUrl: 'https://example.com',
      fetch: jsonFetch,
      signingKeys: [signingKey],
    });
    await expect(jsonClient.sendMessage('secret')).rejects.toMatchObject({
      status: 502,
      code: undefined,
      requestId: undefined,
    });
  });

  it('aborts discovery and request fetches that exceed the request timeout', async () => {
    const hanging = (init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => {
          reject(new DOMException('The operation was aborted.', 'AbortError'));
        });
      });

    const discoveryTimeoutFetch = vi.fn<typeof fetch>((_input, init) =>
      hanging(init),
    );
    const discoveryTimeoutClient = new SecureChannelClient({
      baseUrl: 'https://example.com',
      fetch: discoveryTimeoutFetch,
      signingKeys: [signingKey],
      requestTimeoutMs: 10,
    });
    await expect(
      discoveryTimeoutClient.sendMessage('secret'),
    ).rejects.toMatchObject({ name: 'AbortError' });
    expect(discoveryTimeoutFetch).toHaveBeenCalledTimes(1);

    const requestTimeoutFetch = vi.fn<typeof fetch>(async (input, init) => {
      const url = new URL(requestUrl(input));
      if (url.pathname === '/v1/secure-channel/keys') {
        return Response.json(discovery());
      }
      return hanging(init);
    });
    const requestTimeoutClient = new SecureChannelClient({
      baseUrl: 'https://example.com',
      fetch: requestTimeoutFetch,
      signingKeys: [signingKey],
      requestTimeoutMs: 10,
    });
    await expect(
      requestTimeoutClient.sendMessage('secret'),
    ).rejects.toMatchObject({ name: 'AbortError' });
    expect(requestTimeoutFetch).toHaveBeenCalledTimes(2);
  });
});
