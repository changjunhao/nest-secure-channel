/*
 * 用途：验证签名密钥环的启动校验、轮换期多 kid 接受与未知 kid 行为。
 * Purpose: Verify signing key ring startup validation, multi-kid acceptance during rotation, and unknown-kid behavior.
 * 运行位置：Vitest 单元测试进程。
 * Runtime: The Vitest unit-test process.
 */
import { ConfigService } from '@nestjs/config';
import { describe, expect, it } from 'vitest';
import { Environment } from '../../config/environment.js';
import { SigningKeyService } from './signing-key.service.js';

/**
 * 构造只提供签名密钥环配置的测试替身。
 * Build a test double that only supplies the signing key ring configuration.
 * @param value SECURE_CHANNEL_SIGNING_KEYS_JSON 的原始值。/ Raw value for SECURE_CHANNEL_SIGNING_KEYS_JSON.
 * @returns 可注入 SigningKeyService 的配置替身。/ Configuration double injectable into SigningKeyService.
 */
function configFor(value: string) {
  return {
    getOrThrow: (name: string) => {
      if (name !== 'SECURE_CHANNEL_SIGNING_KEYS_JSON') {
        throw new Error(`Unexpected config key: ${name}`);
      }
      return value;
    },
  } as unknown as ConfigService<Environment, true>;
}

const secret = 'A'.repeat(43);

describe('SigningKeyService', () => {
  it('accepts multiple kids during rotation and never exposes secret values', () => {
    const service = new SigningKeyService(
      configFor(
        JSON.stringify([
          { kid: 'old-key', secret },
          { kid: 'new-key', secret: 'B'.repeat(43) },
        ]),
      ),
    );
    service.onModuleInit();

    expect(service.getAcceptedKids()).toEqual(['old-key', 'new-key']);
    expect(service.getSecret('old-key')).toEqual(
      Buffer.from(secret, 'base64url'),
    );
    expect(service.getSecret('missing')).toBeUndefined();
  });

  it('rejects malformed JSON, duplicate kids, and short secrets', () => {
    const malformed = new SigningKeyService(configFor('{broken'));
    expect(() => malformed.onModuleInit()).toThrow('must be valid JSON');

    const duplicate = new SigningKeyService(
      configFor(
        JSON.stringify([
          { kid: 'same', secret },
          { kid: 'same', secret },
        ]),
      ),
    );
    expect(() => duplicate.onModuleInit()).toThrow('duplicated');

    const short = new SigningKeyService(
      configFor(
        JSON.stringify([
          { kid: 'short', secret: Buffer.alloc(16, 1).toString('base64url') },
        ]),
      ),
    );
    expect(() => short.onModuleInit()).toThrow('at least 32 bytes');

    const empty = new SigningKeyService(configFor('[]'));
    expect(() => empty.onModuleInit()).toThrow();
  });
});
