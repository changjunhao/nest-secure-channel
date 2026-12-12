import { beforeEach, describe, expect, it, vi } from 'vitest';
import { RedisService } from './redis.service.js';
import { RedisThrottlerStorage } from './redis-throttler.storage.js';

describe('RedisThrottlerStorage', () => {
  const client = { eval: vi.fn() };
  const redis = {
    getClient: () => client,
    execute: vi.fn((operation: () => Promise<unknown>) => operation()),
  } as unknown as RedisService;
  let storage: RedisThrottlerStorage;

  beforeEach(() => {
    vi.clearAllMocks();
    storage = new RedisThrottlerStorage(redis);
  });

  it('maps an allowed atomic Redis result', async () => {
    client.eval.mockResolvedValue([1, 60_000, 0, 0]);

    await expect(
      storage.increment('route:key', 60_000, 10, 60_000, 'challenge'),
    ).resolves.toEqual({
      totalHits: 1,
      timeToExpire: 60_000,
      isBlocked: false,
      timeToBlockExpire: 0,
    });
    expect(client.eval.mock.calls[0][1].keys[0]).toContain('challenge');
  });

  it('preserves block expiry returned by Redis', async () => {
    client.eval.mockResolvedValue([11, 50_000, 1, 30_000]);

    await expect(
      storage.increment('route:key', 60_000, 10, 30_000, 'messages'),
    ).resolves.toMatchObject({ isBlocked: true, timeToBlockExpire: 30_000 });
  });
});
