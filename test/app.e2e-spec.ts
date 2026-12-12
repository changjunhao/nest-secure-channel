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

  beforeAll(async () => {
    redis = await startTestRedis();
    key = await generateTestKey();
    context = await startTestApp({ redisUrl: redis.url, key });
  });

  afterAll(async () => {
    if (context) await context.app.close();
    if (redis) await redis.stop();
  });

  it('/ (GET)', async () => {
    if (!context) throw new Error('Test application did not start');
    await request(context.url).get('/').expect(200).expect('Hello World!');
  });
});
