import { beforeEach, describe, expect, it, vi } from 'vitest';
import { RedisService } from '../../redis/redis.service.js';
import {
  ChallengeRecord,
  SECURE_CHANNEL_MESSAGE_METHOD,
  SECURE_CHANNEL_MESSAGE_PATH,
} from '../secure-channel.types.js';
import { RedisChallengeStore } from './redis-challenge.store.js';

describe('RedisChallengeStore', () => {
  const client = {
    set: vi.fn(),
    get: vi.fn(),
    eval: vi.fn(),
  };
  const redis = {
    getClient: () => client,
    execute: vi.fn((operation: () => Promise<unknown>) => operation()),
  } as unknown as RedisService;
  const record: ChallengeRecord = {
    kid: 'key-1',
    audience: 'nest-secure-channel',
    method: SECURE_CHANNEL_MESSAGE_METHOD,
    path: SECURE_CHANNEL_MESSAGE_PATH,
    issuedAt: 1,
    expiresAt: 60_001,
  };
  let store: RedisChallengeStore;

  beforeEach(() => {
    vi.clearAllMocks();
    store = new RedisChallengeStore(redis);
  });

  it('uses a hashed Redis key and NX PX creation', async () => {
    client.set.mockResolvedValue('OK');
    const nonce = 'A'.repeat(43);

    await expect(store.create(nonce, record, 60_000)).resolves.toBe(true);
    const [key, raw, options] = client.set.mock.calls[0];
    expect(key).not.toContain(nonce);
    expect(key).toMatch(/^secure-channel:challenge:/);
    expect(raw).toBe(JSON.stringify(record));
    expect(options).toEqual({ NX: true, PX: 60_000 });
  });

  it('returns parsed records and rejects malformed storage', async () => {
    client.get.mockResolvedValueOnce(JSON.stringify(record));
    await expect(store.find('A'.repeat(43))).resolves.toMatchObject({ record });

    client.get.mockResolvedValueOnce('{broken');
    await expect(store.find('A'.repeat(43))).resolves.toBeNull();
  });

  it('maps the atomic compare-and-delete result to a boolean', async () => {
    client.eval.mockResolvedValueOnce(1);
    const challenge = {
      key: 'key',
      raw: JSON.stringify(record),
      record,
    };
    await expect(store.consume(challenge)).resolves.toBe(true);

    client.eval.mockResolvedValueOnce(0);
    await expect(store.consume(challenge)).resolves.toBe(false);
  });
});
