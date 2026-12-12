import { describe, expect, it } from 'vitest';
import { environmentSchema } from './environment.js';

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
