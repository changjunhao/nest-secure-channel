/*
 * 用途：让两个独立 Nest 应用容器共享真实 Redis，验证跨实例 nonce 消费、共享限流和 Redis 故障关闭。
 * Purpose: Share real Redis between two independent Nest application containers to verify cross-instance nonce consumption, shared throttling, and fail-closed behavior.
 * 运行位置：同一 Vitest e2e 进程中的两个应用容器；这不是完整跨机器部署或分布式事务证明。
 * Runtime: Two application containers in one Vitest e2e process; this is not a full cross-machine deployment or distributed-transaction proof.
 */
import {
  createSignatureHeaders,
  sendSigned,
} from './helpers/secure-channel-request.js';
import {
  flushTestRedis,
  startTestRedis,
  TestRedis,
} from './helpers/redis-container.js';
import { startTestApp } from './helpers/secure-channel-app.js';
import {
  generateTestKey,
  generateTestSigningKey,
  TestKey,
  TestSigningKey,
} from './helpers/secure-channel-test-keys.js';

describe('Secure channel multi-instance behavior (e2e)', () => {
  let redis: TestRedis;
  let key: TestKey;
  let signingKey: TestSigningKey;
  let first: Awaited<ReturnType<typeof startTestApp>>;
  let second: Awaited<ReturnType<typeof startTestApp>>;
  let redisStopped = false;

  // 两个应用使用相同密钥、签名密钥和 Redis，但拥有独立 Nest 容器、HTTP 适配器和监听端口。
  // Both applications share keys, the signing key, and Redis while using independent Nest containers, HTTP adapters, and listening ports.
  beforeAll(async () => {
    redis = await startTestRedis();
    key = await generateTestKey();
    signingKey = generateTestSigningKey();
    const options = {
      redisUrl: redis.url,
      key,
      signingKey,
      env: { SIGNED_LIMIT: '40', SEALED_LIMIT: '1000' },
    };
    first = await startTestApp(options);
    second = await startTestApp(options);
  });

  beforeEach(async () => {
    await flushTestRedis(redis.url);
  });

  // 先关闭两个应用；故障场景已主动停止 Redis 时，通过标志避免重复停止。
  // Close both applications first; the flag prevents a second stop when the failure scenario already stopped Redis.
  afterAll(async () => {
    await first.app.close();
    await second.app.close();
    if (!redisStopped) {
      await redis.stop();
    }
  });

  it('consumes a signed nonce on another instance and rejects the replay', async () => {
    const body = JSON.stringify({ message: 'cross-instance' });
    const headers = createSignatureHeaders({
      method: 'POST',
      target: '/v1/examples/messages',
      rawBody: body,
      kid: signingKey.kid,
      secret: signingKey.secret,
    });

    const accepted = await fetch(`${second.url}/v1/examples/messages`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body,
    });
    expect(accepted.status).toBe(200);

    const replay = await fetch(`${first.url}/v1/examples/messages`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body,
    });
    expect(replay.status).toBe(401);
    expect((await replay.json()).code).toBe('SIGNATURE_INVALID');
  });

  // 跨两个容器交替发送 32 份副本，只断言原子消费的一个赢家，不断言业务 exactly-once。
  // Alternate 32 copies across both containers and assert one atomic-consumption winner, not exactly-once business processing.
  it('permits one winner across concurrent requests to both instances', async () => {
    const body = JSON.stringify({ message: 'cross-instance-race' });
    const headers = createSignatureHeaders({
      method: 'POST',
      target: '/v1/examples/messages',
      rawBody: body,
      kid: signingKey.kid,
      secret: signingKey.secret,
      nonce: 'M'.repeat(22),
    });
    const responses = await Promise.all(
      Array.from({ length: 32 }, (_, index) =>
        fetch(
          `${index % 2 === 0 ? first.url : second.url}/v1/examples/messages`,
          {
            method: 'POST',
            headers: { 'content-type': 'application/json', ...headers },
            body,
          },
        ),
      ),
    );

    expect(responses.filter(({ status }) => status === 200)).toHaveLength(1);
    expect(responses.filter(({ status }) => status === 401)).toHaveLength(31);
  });

  it('shares signed rate limits across instances', async () => {
    // 两个容器使用同一 signed 命名限流桶，40 次共享额度用完后下一次必须被阻断。
    // Both containers use the same signed named throttler bucket, so the request after 40 shared successes must be blocked.
    const statuses: number[] = [];
    for (let index = 0; index < 20; index += 1) {
      const left = await sendSigned(first.url, {
        path: '/v1/examples/messages',
        body: JSON.stringify({ message: `shared-${index}-a` }),
        kid: signingKey.kid,
        secret: signingKey.secret,
      });
      statuses.push(left.status);
      const right = await sendSigned(second.url, {
        path: '/v1/examples/messages',
        body: JSON.stringify({ message: `shared-${index}-b` }),
        kid: signingKey.kid,
        secret: signingKey.secret,
      });
      statuses.push(right.status);
    }
    const extra = await sendSigned(first.url, {
      path: '/v1/examples/messages',
      body: JSON.stringify({ message: 'shared-extra' }),
      kid: signingKey.kid,
      secret: signingKey.secret,
    });
    statuses.push(extra.status);

    expect(statuses.slice(0, 40)).toEqual(Array(40).fill(200));
    expect(statuses[40]).toBe(429);
  });

  // 主动停止隔离 Redis 后，服务端必须返回 503，而不是退回实例内存或继续放行。
  // After deliberately stopping isolated Redis, the server must return 503 rather than falling back to process memory or continuing.
  it('fails closed when Redis becomes unavailable', async () => {
    await redis.stop();
    redisStopped = true;

    const response = await sendSigned(first.url, {
      path: '/v1/examples/messages',
      body: JSON.stringify({ message: 'redis-down' }),
      kid: signingKey.kid,
      secret: signingKey.secret,
    });
    expect(response.status).toBe(503);
    expect((await response.json()).code).toBe('SECURE_CHANNEL_UNAVAILABLE');
  });
});
