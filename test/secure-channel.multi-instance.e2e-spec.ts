/*
 * 用途：让两个独立 Nest 应用容器共享真实 Redis，验证跨容器消费、共享限流和 Redis 故障关闭。
 * Purpose: Share real Redis between two independent Nest application containers to verify cross-container consumption, shared throttling, and fail-closed behavior.
 * 运行位置：同一 Vitest e2e 进程中的两个应用容器；这不是完整跨机器部署或分布式事务证明。
 * Runtime: Two application containers in one Vitest e2e process; this is not a full cross-machine deployment or distributed-transaction proof.
 */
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
 * 把相同信封发送到指定应用容器。
 * Submit the same envelope to a selected application container.
 * @param baseUrl 第一个或第二个容器的 URL。/ URL of the first or second container.
 * @param envelope 要提交的加密请求。/ Encrypted request to submit.
 * @returns fetch 的原始 HTTP 响应 Promise。/ Promise for the raw fetch HTTP response.
 */
function postEnvelope(baseUrl: string, envelope: SecureRequestEnvelope) {
  return fetch(`${baseUrl}/v1/secure-channel/messages`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(envelope),
  });
}

describe('Secure channel multi-instance behavior (e2e)', () => {
  let redis: TestRedis;
  let key: TestKey;
  let first: Awaited<ReturnType<typeof startTestApp>>;
  let second: Awaited<ReturnType<typeof startTestApp>>;
  let redisStopped = false;

  // 两个应用使用相同密钥和 Redis，但拥有独立 Nest 容器、HTTP 适配器和监听端口。
  // Both applications share keys and Redis while using independent Nest containers, HTTP adapters, and listening ports.
  beforeAll(async () => {
    redis = await startTestRedis();
    key = await generateTestKey();
    const options = {
      redisUrl: redis.url,
      key,
      env: { CHALLENGE_LIMIT: '40', MESSAGE_LIMIT: '1000' },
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

  /**
   * 在第一个容器获取公钥和 challenge，再把生成的请求用于任意容器。
   * Obtain public keys and a challenge from the first container, then use the generated request against either container.
   * @returns 新加密请求及其响应解密材料。/ New encrypted request and response-decryption material.
   */
  async function requestFromFirstInstance() {
    const keys = await (
      await fetch(`${first.url}/v1/secure-channel/keys`)
    ).json();
    const challenge = await (
      await fetch(`${first.url}/v1/secure-channel/challenges`, {
        method: 'POST',
        body: '{}',
      })
    ).json();
    return createEncryptedRequest(keys.keys[0], challenge);
  }

  it('consumes a challenge on another instance and rejects the replay', async () => {
    const { envelope } = await requestFromFirstInstance();
    expect((await postEnvelope(second.url, envelope)).status).toBe(200);

    const replay = await postEnvelope(first.url, envelope);
    expect(replay.status).toBe(400);
    expect((await replay.json()).code).toBe('CHALLENGE_INVALID');
  });

  // 跨两个容器交替发送 32 份副本，只断言原子消费的一个赢家，不断言业务 exactly-once。
  // Alternate 32 copies across both containers and assert one atomic-consumption winner, not exactly-once business processing.
  it('permits one winner across concurrent requests to both instances', async () => {
    const { envelope } = await requestFromFirstInstance();
    const responses = await Promise.all(
      Array.from({ length: 32 }, (_, index) =>
        postEnvelope(index % 2 === 0 ? first.url : second.url, envelope),
      ),
    );

    expect(responses.filter(({ status }) => status === 200)).toHaveLength(1);
    expect(responses.filter(({ status }) => status === 400)).toHaveLength(31);
  });

  it('shares challenge rate limits across instances', async () => {
    // 两个容器使用同一命名限流桶，40 次共享额度用完后下一次必须被阻断。
    // Both containers use the same named throttler, so the request after 40 shared successes must be blocked.
    const issue = (baseUrl: string) =>
      fetch(`${baseUrl}/v1/secure-channel/challenges`, {
        method: 'POST',
        body: '{}',
      });
    const statuses: number[] = [];
    for (let index = 0; index < 20; index += 1) {
      statuses.push((await issue(first.url)).status);
      statuses.push((await issue(second.url)).status);
    }
    statuses.push((await issue(first.url)).status);

    expect(statuses.slice(0, 40)).toEqual(Array(40).fill(200));
    expect(statuses[40]).toBe(429);
  });

  // 主动停止隔离 Redis 后，服务端必须返回 503，而不是退回实例内存或继续签发。
  // After deliberately stopping isolated Redis, the server must return 503 rather than using process memory or continuing issuance.
  it('fails closed when Redis becomes unavailable', async () => {
    await redis.stop();
    redisStopped = true;

    const response = await fetch(`${first.url}/v1/secure-channel/challenges`, {
      method: 'POST',
      body: '{}',
    });
    expect(response.status).toBe(503);
    expect((await response.json()).code).toBe('SECURE_CHANNEL_UNAVAILABLE');
  });
});
