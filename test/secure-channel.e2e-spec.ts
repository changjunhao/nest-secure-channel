/*
 * 用途：通过真实 NestJS 应用、Node 客户端、JWE 和隔离 Redis 验证安全通道端到端行为。
 * Purpose: Verify secure-channel end-to-end behavior with a real NestJS application, Node client, JWE, and isolated Redis.
 * 运行位置：Vitest e2e 测试进程，由 `pnpm run test:e2e` 加载；覆盖交换、防重放、错误、HTTPS、TTL、限流和请求体上限。
 * Runtime: The Vitest e2e process loaded by `pnpm run test:e2e`; covers exchange, replay protection, errors, HTTPS, TTL, throttling, and body limits.
 */
import { randomUUID } from 'node:crypto';
import { SecureChannelClient } from '../clients/node/secure-channel-client.js';
import { SecureRequestEnvelope } from '../src/secure-channel/secure-channel.schemas.js';
import {
  flushTestRedis,
  startTestRedis,
  TestRedis,
} from './helpers/redis-container.js';
import { startTestApp } from './helpers/secure-channel-app.js';
import { createEncryptedRequest } from './helpers/secure-channel-request.js';
import {
  generateTestKey,
  TestKey,
} from './helpers/secure-channel-test-keys.js';

/**
 * 从真实服务端获取 JWKS 和 challenge，再手工准备一份合法加密请求。
 * Obtain JWKS and a challenge from the real server, then prepare a valid encrypted request manually.
 * @param baseUrl 当前测试应用的随机端口 URL。/ Random-port URL of the current test application.
 * @returns 加密信封、响应私钥及原始 challenge HTTP 响应。/ Encrypted envelope, response private key, and raw challenge HTTP response.
 */
async function prepareRequest(baseUrl: string) {
  const keys = await (await fetch(`${baseUrl}/v1/secure-channel/keys`)).json();
  const challengeResponse = await fetch(
    `${baseUrl}/v1/secure-channel/challenges`,
    {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    },
  );
  const challenge = await challengeResponse.json();
  const encrypted = await createEncryptedRequest(keys.keys[0], challenge);
  return { ...encrypted, challengeResponse };
}

/**
 * 把同一信封提交到消息端点，可附加查询字符串以测试固定上下文限制。
 * Submit an envelope to the message endpoint, optionally adding a query string to test fixed-context restrictions.
 * @param baseUrl 当前测试应用 URL。/ Current test application URL.
 * @param envelope 要提交的请求信封。/ Request envelope to submit.
 * @param suffix 可选 URL 后缀，例如测试用查询字符串。/ Optional URL suffix, such as a test query string.
 * @returns fetch 的原始 HTTP 响应 Promise。/ Promise for the raw fetch HTTP response.
 */
function postEnvelope(
  baseUrl: string,
  envelope: SecureRequestEnvelope,
  suffix = '',
) {
  return fetch(`${baseUrl}/v1/secure-channel/messages${suffix}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(envelope),
  });
}

describe('Secure channel (e2e)', () => {
  let redis: TestRedis;
  let key: TestKey;
  let contexts: Awaited<ReturnType<typeof startTestApp>>[];

  beforeAll(async () => {
    redis = await startTestRedis();
    key = await generateTestKey();
  });

  // 每个场景清空隔离数据库并重新登记应用列表，避免 challenge 和限流状态串扰。
  // Clear the isolated database and reset the application registry for each scenario so challenges and throttles do not leak.
  beforeEach(async () => {
    contexts = [];
    await flushTestRedis(redis.url);
  });

  // 按启动的逆序关闭本用例所有应用，再于 afterAll 停止 Redis。
  // Close every application from this case in reverse startup order, then stop Redis in afterAll.
  afterEach(async () => {
    for (const context of contexts.reverse()) {
      await context.app.close();
    }
  });

  afterAll(async () => {
    await redis.stop();
  });

  /**
   * 启动一个测试应用并登记到 afterEach 清理列表。
   * Start one test application and register it for afterEach cleanup.
   * @param env 仅对本次启动覆盖的环境变量。/ Environment overrides applied only to this startup.
   * @returns 应用关闭句柄和实际 URL。/ Application shutdown handle and actual URL.
   */
  async function boot(env?: Record<string, string>) {
    const context = await startTestApp({ redisUrl: redis.url, key, env });
    contexts.push(context);
    return context;
  }

  it('completes a real encrypted exchange with the Node client', async () => {
    const context = await boot();
    const client = new SecureChannelClient({
      baseUrl: context.url,
      allowInsecureHttp: true,
    });

    await expect(
      client.sendMessage('sensitive payload'),
    ).resolves.toMatchObject({
      accepted: true,
    });
  });

  it('runs encrypted login and idempotent order creation', async () => {
    const context = await boot();
    const client = new SecureChannelClient({
      baseUrl: context.url,
      allowInsecureHttp: true,
    });
    const login = await client.login(
      'changjunhao@meimiao.net',
      'Life.like.summer.flowers',
    );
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

  it('publishes no private JWK material and disables challenge caching', async () => {
    const context = await boot();
    const keys = await (
      await fetch(`${context.url}/v1/secure-channel/keys`)
    ).json();
    expect(keys.keys[0]).not.toHaveProperty('d');

    const prepared = await prepareRequest(context.url);
    expect(prepared.challengeResponse.headers.get('cache-control')).toBe(
      'no-store',
    );
    expect(prepared.challengeResponse.status).toBe(200);
  });

  // 32 路并发只证明 Redis 原子消费产生一个赢家，不证明业务副作用具备持久化 exactly-once 语义。
  // The 32-way race proves one atomic-consumption winner, not durable exactly-once business side effects.
  it('allows only one of 32 concurrent copies of the same request', async () => {
    const context = await boot();
    const { envelope } = await prepareRequest(context.url);
    const responses = await Promise.all(
      Array.from({ length: 32 }, () => postEnvelope(context.url, envelope)),
    );

    expect(responses.filter(({ status }) => status === 200)).toHaveLength(1);
    expect(responses.filter(({ status }) => status === 400)).toHaveLength(31);
    const replay = await postEnvelope(context.url, envelope);
    expect(replay.status).toBe(400);
    expect((await replay.json()).code).toBe('CHALLENGE_INVALID');
  });

  it('does not consume a challenge for invalid ciphertext or query strings', async () => {
    const context = await boot();
    const { envelope } = await prepareRequest(context.url);
    const original = envelope.jwe.ciphertext;
    const tampered = {
      ...envelope,
      jwe: {
        ...envelope.jwe,
        ciphertext: `${original[0] === 'A' ? 'B' : 'A'}${original.slice(1)}`,
      },
    };
    expect((await postEnvelope(context.url, tampered)).status).toBe(400);
    expect(
      (await postEnvelope(context.url, envelope, '?unexpected=true')).status,
    ).toBe(400);
    expect((await postEnvelope(context.url, envelope)).status).toBe(200);
  });

  it('returns a stable problem response for an invalid envelope', async () => {
    const context = await boot();
    const response = await fetch(`${context.url}/v1/secure-channel/messages`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    });

    expect(response.status).toBe(400);
    expect(response.headers.get('content-type')).toContain(
      'application/problem+json',
    );
    expect((await response.json()).code).toBe('INVALID_ENVELOPE');
  });

  it('requires HTTPS for secure channel routes in production', async () => {
    const context = await boot({ NODE_ENV: 'production' });
    const response = await fetch(`${context.url}/v1/secure-channel/keys`);

    expect(response.status).toBe(403);
    expect((await response.json()).code).toBe('HTTPS_REQUIRED');
  });

  it('expires challenges using the Redis TTL', async () => {
    const context = await boot({ SECURE_CHANNEL_CHALLENGE_TTL_MS: '1000' });
    const { envelope } = await prepareRequest(context.url);
    await new Promise((resolve) => setTimeout(resolve, 1_100));

    const response = await postEnvelope(context.url, envelope);
    expect(response.status).toBe(400);
    expect((await response.json()).code).toBe('CHALLENGE_INVALID');
  });

  it('rate-limits public challenge issuance', async () => {
    const context = await boot({ CHALLENGE_LIMIT: '3' });
    const statuses: number[] = [];
    for (let index = 0; index < 4; index += 1) {
      const response = await fetch(
        `${context.url}/v1/secure-channel/challenges`,
        {
          method: 'POST',
          body: '{}',
          headers: { 'content-type': 'application/json' },
        },
      );
      statuses.push(response.status);
    }

    expect(statuses).toEqual([200, 200, 200, 429]);
  });

  // 413 由 Controller 之前的 JSON body parser 产生，不是 SecureChannelFilter 创建的响应。
  // The JSON body parser produces 413 before the controller; SecureChannelFilter does not create this response.
  it('rejects bodies above the parser limit', async () => {
    const context = await boot();
    const response = await fetch(`${context.url}/v1/secure-channel/messages`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ data: 'x'.repeat(70 * 1024) }),
    });

    expect(response.status).toBe(413);
  });
});
