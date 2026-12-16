/*
 * 用途：验证防重放服务的键派生、容差两倍 TTL、重复拒绝与存储故障透传。
 * Purpose: Verify replay protection key derivation, TTL of twice the tolerance, duplicate rejection, and storage failure propagation.
 * 运行位置：Vitest 单元测试进程。
 * Runtime: The Vitest unit-test process.
 */
import { ConfigService } from '@nestjs/config';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { Environment } from '../../config/environment.js';
import { NonceStore } from './nonce.store.js';
import { ReplayProtectionService } from './replay-protection.service.js';

const config = {
  getOrThrow: (name: string) =>
    ({
      SECURE_CHANNEL_AUDIENCE: 'nest-secure-channel',
      SECURE_CHANNEL_TIMESTAMP_TOLERANCE_MS: 60_000,
    })[name],
} as unknown as ConfigService<Environment, true>;

describe('ReplayProtectionService', () => {
  const consumeOnce = vi.fn<NonceStore['consumeOnce']>();
  let service: ReplayProtectionService;

  beforeEach(() => {
    vi.clearAllMocks();
    service = new ReplayProtectionService(
      { consumeOnce } as NonceStore,
      config,
    );
  });

  it('derives a TTL of twice the timestamp tolerance', () => {
    expect(service.ttlMs).toBe(120_000);
  });

  it('hashes the nonce into a namespaced key and consumes once', async () => {
    consumeOnce.mockResolvedValue(true);
    const nonce = 'N'.repeat(22);

    await service.consume(nonce);

    const [key, ttlMs] = consumeOnce.mock.calls[0];
    expect(key).not.toContain(nonce);
    expect(key).toMatch(/^secure-channel:nonce:nest-secure-channel:/);
    expect(ttlMs).toBe(120_000);
  });

  it('rejects a duplicate nonce with SIGNATURE_INVALID', async () => {
    consumeOnce.mockResolvedValue(false);

    await expect(service.consume('N'.repeat(22))).rejects.toMatchObject({
      status: 401,
    });
    try {
      await service.consume('N'.repeat(22));
    } catch (error) {
      expect(
        (error as { getResponse: () => unknown }).getResponse(),
      ).toMatchObject({ code: 'SIGNATURE_INVALID' });
    }
  });

  it('propagates storage failures', async () => {
    consumeOnce.mockRejectedValue(new Error('unavailable'));

    await expect(service.consume('N'.repeat(22))).rejects.toThrow(
      'unavailable',
    );
  });
});
