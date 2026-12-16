/*
 * 用途：验证密钥环只公开公共字段，并覆盖历史密钥、重复 kid、错误指纹和退役密钥行为。
 * Purpose: Verify that the key ring publishes public fields only, and cover previous keys, duplicate kids, mismatched thumbprints, and retired keys.
 * 运行位置：Vitest 单元测试进程。
 * Runtime: The Vitest unit-test process.
 */
import { ConfigService } from '@nestjs/config';
import { beforeEach, describe, expect, it } from 'vitest';
import { Environment } from '../../config/environment.js';
import {
  generateTestKey,
  TestKey,
} from '../../../test/helpers/secure-channel-test-keys.js';
import { KeyProviderService } from './key-provider.service.js';

/**
 * 把测试密钥环序列化为服务实际读取的配置结构。
 * Serialize a test key ring into the configuration structure read by the service.
 * @param keys 要放入配置环的测试密钥。/ Test keys to place in the configured ring.
 * @param activeKid 应作为当前活动密钥的 kid。/ Key ID that should be treated as active.
 * @returns KeyProviderService 所需的配置替身。/ Configuration double required by KeyProviderService.
 */
function configFor(keys: TestKey[], activeKid: string) {
  const values = {
    SECURE_CHANNEL_PRIVATE_KEYS_JSON: JSON.stringify(
      keys.map(({ jwk }) => jwk),
    ),
    SECURE_CHANNEL_ACTIVE_KID: activeKid,
  };
  return {
    getOrThrow: (key: keyof typeof values) => values[key],
  } as unknown as ConfigService<Environment, true>;
}

describe('KeyProviderService', () => {
  let current: TestKey;
  let previous: TestKey;

  // current 模拟新活动密钥，previous 模拟轮换前仍保留或已经退役的密钥。
  // current represents the new active key; previous represents a retained or retired pre-rotation key.
  beforeEach(async () => {
    current = await generateTestKey();
    previous = await generateTestKey();
  });

  it('publishes only public fields and accepts a previous key', async () => {
    const provider = new KeyProviderService(
      configFor([current, previous], current.kid),
    );
    await provider.onModuleInit();

    expect(provider.getActiveKid()).toBe(current.kid);
    expect(provider.getPrivateKey(previous.kid)).toBeDefined();
    expect(provider.getJwks().keys).toHaveLength(2);
    for (const key of provider.getJwks().keys) {
      expect(key).not.toHaveProperty('d');
      expect(key).toMatchObject({
        kty: 'EC',
        crv: 'P-256',
        alg: 'ECDH-ES',
        use: 'enc',
      });
    }
  });

  it('rejects duplicate key IDs', async () => {
    const provider = new KeyProviderService(
      configFor([current, current], current.kid),
    );

    await expect(provider.onModuleInit()).rejects.toThrow(
      'invalid or duplicated',
    );
  });

  it('rejects an unknown active key and a mismatched thumbprint', async () => {
    await expect(
      new KeyProviderService(configFor([current], previous.kid)).onModuleInit(),
    ).rejects.toThrow('does not match');

    const mismatched = {
      ...current,
      jwk: { ...current.jwk, kid: previous.kid },
    };
    await expect(
      new KeyProviderService(
        configFor([mismatched], previous.kid),
      ).onModuleInit(),
    ).rejects.toThrow('invalid or duplicated');
  });

  it('rejects retired keys after they leave the configured ring', async () => {
    const provider = new KeyProviderService(configFor([current], current.kid));
    await provider.onModuleInit();

    expect(() => provider.getPrivateKey(previous.kid)).toThrow(
      'Unknown secure channel key',
    );
  });

  it('rejects malformed private key JSON config', async () => {
    const config = {
      getOrThrow: (key: string) =>
        key === 'SECURE_CHANNEL_PRIVATE_KEYS_JSON'
          ? '{not-json'
          : current.kid,
    } as unknown as ConfigService<Environment, true>;

    await expect(new KeyProviderService(config).onModuleInit()).rejects.toThrow(
      'must be valid JSON',
    );
  });
});
