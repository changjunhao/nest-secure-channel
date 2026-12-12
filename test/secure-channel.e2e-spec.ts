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
