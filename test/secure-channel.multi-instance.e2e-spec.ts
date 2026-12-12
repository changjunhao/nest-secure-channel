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

  afterAll(async () => {
    await first.app.close();
    await second.app.close();
    if (!redisStopped) {
      await redis.stop();
    }
  });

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
