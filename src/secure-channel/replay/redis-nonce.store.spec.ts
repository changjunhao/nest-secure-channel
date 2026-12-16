/*
 * 用途：验证一次性 nonce 存储使用带 TTL 的 NX 写入，并把 OK/空结果映射为布尔值。
 * Purpose: Verify single-use nonce storage uses NX with a TTL and maps OK/null results to booleans.
 * 运行位置：Vitest 单元测试进程，Redis API 使用 mock。
 * Runtime: The Vitest unit-test process with mocked Redis APIs.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { RedisService } from '../../redis/redis.service.js';
import { RedisNonceStore } from './redis-nonce.store.js';

describe('RedisNonceStore', () => {
  const client = { set: vi.fn() };
  const redis = {
    getClient: () => client,
    execute: vi.fn((operation: () => Promise<unknown>) => operation()),
  } as unknown as RedisService;
  let store: RedisNonceStore;

  beforeEach(() => {
    vi.clearAllMocks();
    store = new RedisNonceStore(redis);
  });

  it('claims a nonce with SET key 1 NX PX ttl', async () => {
    client.set.mockResolvedValue('OK');

    await expect(store.consumeOnce('key-1', 120_000)).resolves.toBe(true);
    expect(client.set).toHaveBeenCalledWith('key-1', '1', {
      NX: true,
      PX: 120_000,
    });
  });

  it('reports a duplicate nonce as not claimed', async () => {
    client.set.mockResolvedValue(null);

    await expect(store.consumeOnce('key-1', 120_000)).resolves.toBe(false);
  });

  it('propagates storage failures', async () => {
    client.set.mockRejectedValue(new Error('redis down'));

    await expect(store.consumeOnce('key-1', 120_000)).rejects.toThrow(
      'redis down',
    );
  });
});
