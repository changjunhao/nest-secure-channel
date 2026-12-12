/*
 * 用途：验证 challenge 签发时的随机数和上下文绑定，以及无效记录和消费竞争失败都会被拒绝。
 * Purpose: Verify nonce generation and context binding during issuance, plus rejection of invalid records and lost consumption races.
 * 运行位置：Vitest 单元测试进程，存储、配置和密钥服务均使用测试替身。
 * Runtime: The Vitest unit-test process with test doubles for storage, configuration, and keys.
 */
import { ConfigService } from '@nestjs/config';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { MockedFunction } from 'vitest';
import { Environment } from '../../config/environment.js';
import { KeyProviderService } from '../keys/key-provider.service.js';
import {
  SECURE_CHANNEL_MESSAGE_METHOD,
  SECURE_CHANNEL_MESSAGE_PATH,
  StoredChallenge,
} from '../secure-channel.types.js';
import { ChallengeStore } from './challenge.store.js';
import { ChallengeService } from './challenge.service.js';

const config = {
  getOrThrow: (key: string) =>
    ({
      SECURE_CHANNEL_CHALLENGE_TTL_MS: 60_000,
      SECURE_CHANNEL_AUDIENCE: 'nest-secure-channel',
    })[key],
} as unknown as ConfigService<Environment, true>;
const keys = { getActiveKid: () => 'key-1' } as KeyProviderService;

/**
 * 创建一份当前有效的存储记录，测试可只修改 kid 或到期时间来模拟失败场景。
 * Create a currently valid stored record that tests can adjust by kid or expiry to simulate failure scenarios.
 * @returns 带原始字符串和解析记录的 challenge。/ Challenge containing both raw and parsed records.
 */
function storedChallenge(): StoredChallenge {
  const issuedAt = Date.now();
  return {
    key: 'hashed-key',
    raw: 'raw-record',
    record: {
      kid: 'key-1',
      audience: 'nest-secure-channel',
      method: SECURE_CHANNEL_MESSAGE_METHOD,
      path: SECURE_CHANNEL_MESSAGE_PATH,
      issuedAt,
      expiresAt: issuedAt + 60_000,
    },
  };
}

describe('ChallengeService', () => {
  let store: ChallengeStore;
  let service: ChallengeService;
  let createMock: MockedFunction<ChallengeStore['create']>;
  let findMock: MockedFunction<ChallengeStore['find']>;
  let consumeMock: MockedFunction<ChallengeStore['consume']>;

  // 为每个用例重建存储 mock，分别观察创建、查找和消费调用。
  // Recreate storage mocks for each case to observe create, find, and consume calls independently.
  beforeEach(() => {
    createMock = vi.fn<ChallengeStore['create']>().mockResolvedValue(true);
    findMock = vi.fn<ChallengeStore['find']>();
    consumeMock = vi.fn<ChallengeStore['consume']>().mockResolvedValue(true);
    store = {
      create: createMock,
      find: findMock,
      consume: consumeMock,
    };
    service = new ChallengeService(store, config, keys);
  });

  it('issues a 256-bit nonce bound to the fixed message context', async () => {
    const challenge = await service.create();

    expect(challenge.nonce).toHaveLength(43);
    expect(challenge.kid).toBe('key-1');
    expect(createMock).toHaveBeenCalledWith(
      challenge.nonce,
      expect.objectContaining({
        method: 'POST',
        path: '/v1/secure-channel/messages',
      }),
      60_000,
    );
  });

  it('rejects unknown, expired, or wrong-key challenges', async () => {
    findMock.mockResolvedValue(null);
    await expect(
      service.findValid('A'.repeat(43), 'key-1'),
    ).rejects.toMatchObject({ status: 400 });

    const expired = storedChallenge();
    expired.record.expiresAt = Date.now() - 1;
    findMock.mockResolvedValue(expired);
    await expect(
      service.findValid('A'.repeat(43), 'key-1'),
    ).rejects.toMatchObject({ status: 400 });

    const valid = storedChallenge();
    findMock.mockResolvedValue(valid);
    await expect(
      service.findValid('A'.repeat(43), 'another-key'),
    ).rejects.toMatchObject({ status: 400 });
  });

  it('rejects a lost atomic consumption race', async () => {
    consumeMock.mockResolvedValue(false);

    await expect(service.consume(storedChallenge())).rejects.toMatchObject({
      status: 400,
    });
  });
});
