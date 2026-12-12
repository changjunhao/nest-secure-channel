import { ConfigService } from '@nestjs/config';
import { beforeEach, describe, expect, it } from 'vitest';
import { Environment } from '../../config/environment.js';
import {
  generateTestKey,
  TestKey,
} from '../../../test/helpers/secure-channel-test-keys.js';
import { KeyProviderService } from './key-provider.service.js';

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
});
