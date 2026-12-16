/*
 * 用途：验证环境变量的本地默认值、时间戳容差范围、签名密钥必填与可信代理输入限制。
 * Purpose: Verify local environment defaults, timestamp tolerance range, required signing keys, and trusted-proxy input restrictions.
 * 运行位置：Vitest 单元测试进程。
 * Runtime: The Vitest unit-test process.
 */
import { describe, expect, it } from 'vitest';
import { environmentSchema } from './environment.js';

// 仅提供 Schema 要求的字段，其余字段用于验证默认值是否按预期补齐。
// Supply only required schema fields so the tests can verify that defaults fill in the rest.
const required = {
  SECURE_CHANNEL_PRIVATE_KEYS_JSON: '[]',
  SECURE_CHANNEL_ACTIVE_KID: 'test-key',
  SECURE_CHANNEL_SIGNING_KEYS_JSON: '[]',
};

describe('environmentSchema', () => {
  it('applies safe local defaults', () => {
    const config = environmentSchema.parse(required);

    expect(config.SECURE_CHANNEL_TIMESTAMP_TOLERANCE_MS).toBe(60_000);
    expect(config.SECURE_CHANNEL_MAX_PLAINTEXT_BYTES).toBe(16_384);
    expect(config.SIGNED_LIMIT).toBe(60);
    expect(config.SEALED_LIMIT).toBe(20);
    expect(config.TRUST_PROXY).toBeUndefined();
  });

  it('requires the signing key ring configuration', () => {
    const { SECURE_CHANNEL_SIGNING_KEYS_JSON: _ignored, ...withoutSigning } =
      required;
    expect(() => environmentSchema.parse(withoutSigning)).toThrow();
  });

  it('rejects a timestamp tolerance outside the allowed range', () => {
    expect(() =>
      environmentSchema.parse({
        ...required,
        SECURE_CHANNEL_TIMESTAMP_TOLERANCE_MS: '120001',
      }),
    ).toThrow();
    expect(() =>
      environmentSchema.parse({
        ...required,
        SECURE_CHANNEL_TIMESTAMP_TOLERANCE_MS: '4999',
      }),
    ).toThrow();
  });

  it('rejects a numeric trust proxy hop count', () => {
    expect(() =>
      environmentSchema.parse({ ...required, TRUST_PROXY: '1' }),
    ).toThrow();
  });

  it('treats an empty trust proxy value as unset', () => {
    expect(
      environmentSchema.parse({ ...required, TRUST_PROXY: '' }).TRUST_PROXY,
    ).toBeUndefined();
  });
});
