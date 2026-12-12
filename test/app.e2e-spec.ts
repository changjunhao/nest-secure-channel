/*
 * 用途：通过真实 HTTP 请求验证根路由，确认测试应用、NodeAdapter 和隔离 Redis 能整体启动。
 * Purpose: Verify the root route through a real HTTP request, confirming that the test app, NodeAdapter, and isolated Redis start together.
 * 运行位置：Vitest e2e 测试进程，由 `pnpm run test:e2e` 加载。
 * Runtime: The Vitest e2e process, loaded by `pnpm run test:e2e`.
 */
import request from 'supertest';
import { afterAll, beforeAll, describe, it } from 'vitest';
import { startTestRedis, TestRedis } from './helpers/redis-container.js';
import { startTestApp } from './helpers/secure-channel-app.js';
import {
  generateTestKey,
  TestKey,
} from './helpers/secure-channel-test-keys.js';

describe('AppController (e2e)', () => {
  let redis: TestRedis;
  let key: TestKey;
  let context: Awaited<ReturnType<typeof startTestApp>> | undefined;

  // 整组用例只启动一次应用和 Redis，因为根路由测试不修改共享状态。
  // Start the application and Redis once for this suite because the root-route test does not mutate shared state.
  beforeAll(async () => {
    redis = await startTestRedis();
    key = await generateTestKey();
    context = await startTestApp({ redisUrl: redis.url, key });
  });

  // 先关闭应用以释放 Redis 客户端，再停止 Redis 服务。
  // Close the application to release Redis clients before stopping Redis itself.
  afterAll(async () => {
    if (context) await context.app.close();
    if (redis) await redis.stop();
  });

  it('/ (GET)', async () => {
    if (!context) throw new Error('Test application did not start');
    await request(context.url).get('/').expect(200).expect('Hello World!');
  });
});
