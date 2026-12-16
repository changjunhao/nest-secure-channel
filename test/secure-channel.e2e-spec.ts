/*
 * 用途：通过真实 NestJS 应用、Node 客户端、HMAC 签名、JWE 加密档和隔离 Redis 验证 v2 分层安全通道端到端行为。
 * Purpose: Verify v2 tiered secure-channel end-to-end behavior with a real NestJS application, Node client, HMAC signatures, encrypted tier JWE, and isolated Redis.
 * 运行位置：Vitest e2e 测试进程，由 `pnpm run test:e2e` 加载；覆盖签名、加密档、防重放、错误、HTTPS、时间窗、限流和请求体上限。
 * Runtime: The Vitest e2e process loaded by `pnpm run test:e2e`; covers signatures, encrypted tier, replay protection, errors, HTTPS, timestamp window, throttling, and body limits.
 */
import { randomUUID } from 'node:crypto';
import { SecureChannelClient } from '../clients/node/secure-channel-client.js';
import {
  DEMO_EMAIL,
  DEMO_PASSWORD,
} from '../src/examples/business-example.service.js';
import { SIGNATURE_HEADERS } from '../src/secure-channel/signing/signature.js';
import { ChannelDiscovery } from '../src/secure-channel/secure-channel.types.js';
import {
  flushTestRedis,
  startTestRedis,
  TestRedis,
} from './helpers/redis-container.js';
import { startTestApp } from './helpers/secure-channel-app.js';
import {
  createSealedRequest,
  createSignatureHeaders,
  sendSigned,
  SendSignedOptions,
} from './helpers/secure-channel-request.js';
import {
  generateTestKey,
  TestKey,
  TestSigningKey,
} from './helpers/secure-channel-test-keys.js';

/** 发现文档响应解析结果。/ Parsed discovery response. */
async function getDiscovery(baseUrl: string) {
  const response = await fetch(`${baseUrl}/v1/secure-channel/keys`);
  return {
    response,
    body: (await response.json()) as ChannelDiscovery,
  };
}

/** 测试上下文，包含 URL 与本次应用使用的签名密钥。/ Test context with URL and the signing key used by this application. */
type Context = Awaited<ReturnType<typeof startTestApp>>;

/**
 * 使用当前应用的签名密钥发送一次签名请求。
 * Send one signed request using the current application's signing key.
 */
function signed(
  context: Context,
  path: string,
  options: Omit<SendSignedOptions, 'path' | 'kid' | 'secret'> &
    Partial<Pick<SendSignedOptions, 'kid' | 'secret'>> = {},
) {
  return sendSigned(context.url, {
    path,
    kid: context.signingKey.kid,
    secret: context.signingKey.secret,
    ...options,
  });
}

describe('Secure channel v2 (e2e)', () => {
  let redis: TestRedis;
  let key: TestKey;
  let contexts: Context[];

  beforeAll(async () => {
    redis = await startTestRedis();
    key = await generateTestKey();
  });

  beforeEach(async () => {
    contexts = [];
    await flushTestRedis(redis.url);
  });

  afterEach(async () => {
    for (const context of contexts.reverse()) {
      await context.app.close();
    }
  });

  afterAll(async () => {
    await redis.stop();
  });

  /**
   * 启动一个测试应用并登记到清理列表。
   * Start one test application and register it for cleanup.
   */
  async function boot(
    env?: Record<string, string>,
    signingKey?: TestSigningKey,
  ) {
    const context = await startTestApp({
      redisUrl: redis.url,
      key,
      signingKey,
      env,
    });
    contexts.push(context);
    return context;
  }

  it('completes a real plaintext signed exchange with the Node client', async () => {
    const context = await boot();
    const client = new SecureChannelClient({
      baseUrl: context.url,
      allowInsecureHttp: true,
      signingKeys: [context.signingKey],
    });

    const receipt = await client.sendMessage('plaintext payload');
    expect(receipt).toMatchObject({ accepted: true });
    expect(receipt.receivedAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);

    const response = await signed(context, '/v1/examples/messages', {
      body: JSON.stringify({ message: 'plaintext response' }),
    });
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toContain('application/json');
    expect(await response.json()).toMatchObject({ accepted: true });
  });

  it('runs encrypted login and signed idempotent order creation', async () => {
    const context = await boot();
    const client = new SecureChannelClient({
      baseUrl: context.url,
      allowInsecureHttp: true,
      signingKeys: [context.signingKey],
    });
    const login = await client.login(DEMO_EMAIL, DEMO_PASSWORD);
    const orderInput = {
      accessToken: login.accessToken,
      idempotencyKey: randomUUID(),
      amount: 12_900,
      currency: 'CNY' as const,
    };

    const created = await client.createOrder(orderInput);
    const repeated = await client.createOrder(orderInput);

    expect(login).toMatchObject({
      action: 'login',
      tokenType: 'Bearer',
      expiresIn: 300,
    });
    expect(created).toMatchObject({
      action: 'create-order',
      status: 'created',
      idempotentReplay: false,
    });
    expect(repeated).toEqual({ ...created, idempotentReplay: true });
  });

  it('publishes discovery without private key material or signing secrets', async () => {
    const context = await boot();
    const { response, body } = await getDiscovery(context.url);

    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('public, max-age=60');
    expect(body.activeKid).toBe(key.kid);
    expect(body.signingKids).toEqual([context.signingKey.kid]);
    expect(body.audience).toBe('nest-secure-channel');
    expect(body.signatureVersion).toBe(1);
    expect(body.keys).toHaveLength(1);
    expect(body.keys[0]).not.toHaveProperty('d');
    expect(JSON.stringify(body)).not.toContain(context.signingKey.secret);
  });

  it('rejects missing, malformed, and unknown signing headers with stable problem codes', async () => {
    const context = await boot();
    const body = JSON.stringify({ message: 'hi' });

    const missing = await fetch(`${context.url}/v1/examples/messages`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body,
    });
    expect(missing.status).toBe(401);
    expect(missing.headers.get('content-type')).toContain(
      'application/problem+json',
    );
    expect((await missing.json()).code).toBe('SIGNATURE_REQUIRED');

    const malformed = await fetch(`${context.url}/v1/examples/messages`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        [SIGNATURE_HEADERS.kid]: 'bad kid!',
        [SIGNATURE_HEADERS.timestamp]: '123',
        [SIGNATURE_HEADERS.nonce]: 'short',
        [SIGNATURE_HEADERS.signature]: 'short',
      },
      body,
    });
    expect(malformed.status).toBe(401);
    expect((await malformed.json()).code).toBe('SIGNATURE_REQUIRED');

    const unknown = await signed(context, '/v1/examples/messages', {
      body,
      kid: 'unknown-key',
    });
    expect(unknown.status).toBe(401);
    expect((await unknown.json()).code).toBe('SIGNATURE_INVALID');
  });

  it('rejects tampered requests without consuming their nonce and blocks replays', async () => {
    const context = await boot();
    const nonce = 'N'.repeat(22);
    const timestamp = Date.now();
    const originalBody = JSON.stringify({ message: 'original' });
    const headers = createSignatureHeaders({
      method: 'POST',
      target: '/v1/examples/messages',
      rawBody: originalBody,
      kid: context.signingKey.kid,
      secret: context.signingKey.secret,
      timestamp,
      nonce,
    });

    const tampered = await fetch(`${context.url}/v1/examples/messages`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify({ message: 'tampered' }),
    });
    expect(tampered.status).toBe(401);
    expect((await tampered.json()).code).toBe('SIGNATURE_INVALID');

    // 篡改请求没有消费 nonce，原始合法请求仍可使用同一 nonce 成功。
    const original = await fetch(`${context.url}/v1/examples/messages`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: originalBody,
    });
    expect(original.status).toBe(200);

    // 同一请求再次重放必须失败。
    const replay = await fetch(`${context.url}/v1/examples/messages`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: originalBody,
    });
    expect(replay.status).toBe(401);
    expect((await replay.json()).code).toBe('SIGNATURE_INVALID');

    // 签名目标不匹配（签发给 messages 却发往 orders）必须失败。
    const targetMismatch = await fetch(`${context.url}/v1/examples/orders`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...createSignatureHeaders({
          method: 'POST',
          target: '/v1/examples/messages',
          rawBody: originalBody,
          kid: context.signingKey.kid,
          secret: context.signingKey.secret,
        }),
      },
      body: originalBody,
    });
    expect(targetMismatch.status).toBe(401);
  });

  // 32 路并发只证明 Redis 原子消费产生一个赢家，不证明业务副作用具备持久化 exactly-once 语义。
  // The 32-way race proves one atomic-consumption winner, not durable exactly-once business side effects.
  it('allows only one of 32 concurrent copies of the same signed request', async () => {
    const context = await boot();
    const body = JSON.stringify({ message: 'race' });
    const headers = createSignatureHeaders({
      method: 'POST',
      target: '/v1/examples/messages',
      rawBody: body,
      kid: context.signingKey.kid,
      secret: context.signingKey.secret,
      nonce: 'R'.repeat(22),
    });
    const responses = await Promise.all(
      Array.from({ length: 32 }, () =>
        fetch(`${context.url}/v1/examples/messages`, {
          method: 'POST',
          headers: { 'content-type': 'application/json', ...headers },
          body,
        }),
      ),
    );

    expect(responses.filter(({ status }) => status === 200)).toHaveLength(1);
    expect(responses.filter(({ status }) => status === 401)).toHaveLength(31);
    const replay = await fetch(`${context.url}/v1/examples/messages`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body,
    });
    expect(replay.status).toBe(401);
    expect((await replay.json()).code).toBe('SIGNATURE_INVALID');
  });

  it('rejects timestamps outside the configured tolerance window', async () => {
    const context = await boot({
      SECURE_CHANNEL_TIMESTAMP_TOLERANCE_MS: '5000',
    });
    const body = JSON.stringify({ message: 'stale' });

    const expired = await signed(context, '/v1/examples/messages', {
      body,
      timestamp: Date.now() - 6_000,
    });
    expect(expired.status).toBe(401);
    expect((await expired.json()).code).toBe('SIGNATURE_EXPIRED');

    const fresh = await signed(context, '/v1/examples/messages', { body });
    expect(fresh.status).toBe(200);
  });

  it('signed tier signs GET targets including query strings and empty bodies', async () => {
    const context = await boot();
    const accepted = await signed(context, '/v1/examples/catalog?page=2', {
      method: 'GET',
    });
    expect(accepted.status).toBe(200);
    expect(await accepted.json()).toEqual({ items: ['demo-item'] });

    const headers = createSignatureHeaders({
      method: 'GET',
      target: '/v1/examples/catalog',
      kid: context.signingKey.kid,
      secret: context.signingKey.secret,
    });
    const mismatched = await fetch(
      `${context.url}/v1/examples/catalog?page=2`,
      { headers },
    );
    expect(mismatched.status).toBe(401);
    expect((await mismatched.json()).code).toBe('SIGNATURE_INVALID');
  });

  it('encrypted tier rejects plaintext and unsigned requests and consumes nonce only after decryption', async () => {
    const context = await boot();
    const { body: discovery } = await getDiscovery(context.url);
    const activeJwk = discovery.keys.find(
      ({ kid }) => kid === discovery.activeKid,
    );
    if (!activeJwk) throw new Error('Active server key missing');
    const loginPayload = {
      action: 'login',
      email: DEMO_EMAIL,
      password: DEMO_PASSWORD,
    };
    const jwe = await createSealedRequest(activeJwk, loginPayload);
    const sealedBody = JSON.stringify(jwe);

    const unsigned = await fetch(`${context.url}/v1/examples/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: sealedBody,
    });
    expect(unsigned.status).toBe(401);
    expect((await unsigned.json()).code).toBe('SIGNATURE_REQUIRED');

    // 明文 body 提交给加密档：验签通过但 JWE 结构/解密失败，且不消费 nonce。
    const nonce = 'E'.repeat(22);
    const plaintextBody = JSON.stringify(loginPayload);
    const plaintextSigned = await signed(context, '/v1/examples/login', {
      body: plaintextBody,
      nonce,
    });
    expect(plaintextSigned.status).toBe(400);
    expect((await plaintextSigned.json()).code).toBe(
      'INVALID_ENCRYPTED_REQUEST',
    );
    const validLogin = await signed(context, '/v1/examples/login', {
      body: sealedBody,
      nonce,
    });
    expect(validLogin.status).toBe(200);
    expect(validLogin.headers.get('content-type')).toContain(
      'application/json',
    );
    expect(await validLogin.json()).toMatchObject({
      action: 'login',
      tokenType: 'Bearer',
    });

    // 密文篡改：解密失败不消费 nonce，原密文随后仍可使用同一 nonce 成功。
    const nonce2 = 'F'.repeat(22);
    const originalCiphertext = jwe.ciphertext ?? '';
    const tamperedBody = JSON.stringify({
      ...jwe,
      ciphertext: `${originalCiphertext[0] === 'A' ? 'B' : 'A'}${originalCiphertext.slice(1)}`,
    });
    const tampered = await signed(context, '/v1/examples/login', {
      body: tamperedBody,
      nonce: nonce2,
    });
    expect(tampered.status).toBe(400);
    expect((await tampered.json()).code).toBe('INVALID_ENCRYPTED_REQUEST');
    const original = await signed(context, '/v1/examples/login', {
      body: sealedBody,
      nonce: nonce2,
    });
    expect(original.status).toBe(200);
    const replay = await signed(context, '/v1/examples/login', {
      body: sealedBody,
      nonce: nonce2,
    });
    expect(replay.status).toBe(401);
    expect((await replay.json()).code).toBe('SIGNATURE_INVALID');
  });

  it('requires HTTPS for channel routes in production', async () => {
    const context = await boot({ NODE_ENV: 'production' });
    const response = await fetch(`${context.url}/v1/secure-channel/keys`);

    expect(response.status).toBe(403);
    expect((await response.json()).code).toBe('HTTPS_REQUIRED');
  });

  it('rate-limits signed and sealed requests separately', async () => {
    const context = await boot({ SIGNED_LIMIT: '2', SEALED_LIMIT: '2' });
    const signedStatuses: number[] = [];
    for (let index = 0; index < 3; index += 1) {
      const response = await signed(context, '/v1/examples/messages', {
        body: JSON.stringify({ message: `rate-${index}` }),
      });
      signedStatuses.push(response.status);
    }
    expect(signedStatuses).toEqual([200, 200, 429]);

    const { body: discovery } = await getDiscovery(context.url);
    const activeJwk = discovery.keys.find(
      ({ kid }) => kid === discovery.activeKid,
    );
    if (!activeJwk) throw new Error('Active server key missing');
    const sealedBody = JSON.stringify(
      await createSealedRequest(activeJwk, {
        action: 'login',
        email: DEMO_EMAIL,
        password: DEMO_PASSWORD,
      }),
    );
    const sealedStatuses: number[] = [];
    for (let index = 0; index < 3; index += 1) {
      const response = await signed(context, '/v1/examples/login', {
        body: sealedBody,
      });
      sealedStatuses.push(response.status);
    }
    expect(sealedStatuses).toEqual([200, 200, 429]);
  });

  // 413 由 Controller 之前的 JSON body parser 产生，不是 SecureChannelFilter 创建的响应。
  // The JSON body parser produces 413 before the controller; SecureChannelFilter does not create this response.
  it('rejects bodies above the parser limit', async () => {
    const context = await boot();
    const response = await fetch(`${context.url}/v1/examples/messages`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ message: 'x'.repeat(70 * 1024) }),
    });

    expect(response.status).toBe(413);
  });
});
