/*
 * 用途：验证环境变量的本地默认值、challenge 有效期上限和可信代理输入限制。
 * Purpose: Verify local environment defaults, the challenge TTL ceiling, and trusted-proxy input restrictions.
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
};

describe('environmentSchema', () => {
  it('applies safe local defaults', () => {
    const config = environmentSchema.parse(required);

    expect(config.SECURE_CHANNEL_CHALLENGE_TTL_MS).toBe(60_000);
    expect(config.SECURE_CHANNEL_MAX_PLAINTEXT_BYTES).toBe(16_384);
    expect(config.CHALLENGE_LIMIT).toBe(10);
    expect(config.TRUST_PROXY).toBeUndefined();
  });

  it('rejects a challenge TTL above two minutes', () => {
    expect(() =>
      environmentSchema.parse({
        ...required,
        SECURE_CHANNEL_CHALLENGE_TTL_MS: '120001',
      }),
    ).toThrow();
  });

  it('rejects a numeric trust proxy hop count', () => {
    expect(() =>
      environmentSchema.parse({ ...required, TRUST_PROXY: '1' }),
    ).toThrow();
  });
});
