/*
 * 用途：用真实测试密钥验证加密档 JWE 请求的正常解密，以及密文/tag、算法、未保护头和明文超限都会被拒绝。
 * Purpose: Use real test keys to verify valid encrypted-tier JWE decryption and rejection of ciphertext/tag tampering, wrong algorithms, unprotected headers, and oversized plaintext.
 * 运行位置：Vitest 单元测试进程，不启动 HTTP 服务或 Redis。
 * Runtime: The Vitest unit-test process; no HTTP server or Redis is started.
 */
import { ConfigService } from '@nestjs/config';
import { FlattenedEncrypt, importJWK, JWK } from 'jose';
import { beforeEach, describe, expect, it } from 'vitest';
import { Environment } from '../../config/environment.js';
import {
  generateTestKey,
  TestKey,
} from '../../../test/helpers/secure-channel-test-keys.js';
import { KeyProviderService } from '../keys/key-provider.service.js';
import { JweCodecService } from './jwe-codec.service.js';

/**
 * 创建只包含本组测试所需配置的 ConfigService 测试替身。
 * Create a ConfigService test double containing only the configuration needed by this suite.
 * @param key 本用例使用的测试密钥。/ Test key used by the current case.
 * @param maxPlaintext 允许的最大明文字节数。/ Maximum permitted plaintext size in bytes.
 * @returns 可注入 JweCodecService 和 KeyProviderService 的配置替身。/ Configuration double injectable into JweCodecService and KeyProviderService.
 */
function configFor(key: TestKey, maxPlaintext = 16_384) {
  const values: Record<string, string | number> = {
    SECURE_CHANNEL_PRIVATE_KEYS_JSON: JSON.stringify([key.jwk]),
    SECURE_CHANNEL_ACTIVE_KID: key.kid,
    SECURE_CHANNEL_MAX_PLAINTEXT_BYTES: maxPlaintext,
  };
  return {
    getOrThrow: (name: string) => values[name],
  } as unknown as ConfigService<Environment, true>;
}

/** 用服务端公钥构造加密档请求 JWE，可选覆盖受保护头。/ Build an encrypted-tier request JWE with the server public key and optional protected-header overrides. */
async function createJwe(
  serverJwk: JWK,
  payload: unknown,
  header: Record<string, unknown> = {},
) {
  if (!serverJwk.kid) throw new Error('Server JWK is missing kid');
  const serverKey = await importJWK(serverJwk, 'ECDH-ES');
  return new FlattenedEncrypt(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({
      alg: 'ECDH-ES',
      enc: 'A256GCM',
      kid: serverJwk.kid,
      v: 2,
      ...header,
    })
    .encrypt(serverKey);
}

describe('JweCodecService', () => {
  let key: TestKey;
  let provider: KeyProviderService;
  let codec: JweCodecService;

  beforeEach(async () => {
    key = await generateTestKey();
    provider = new KeyProviderService(configFor(key));
    await provider.onModuleInit();
    codec = new JweCodecService(provider, configFor(key));
  });

  it('decrypts a valid JWE request into validated plaintext', async () => {
    const publicJwk = provider.getJwks().keys[0];
    const jwe = await createJwe(publicJwk, {
      message: 'sensitive payload',
    });

    await expect(codec.decryptRequest(jwe)).resolves.toEqual({
      message: 'sensitive payload',
    });
  });

  it('rejects ciphertext tampering', async () => {
    const publicJwk = provider.getJwks().keys[0];
    const jwe = await createJwe(publicJwk, {
      message: 'sensitive payload',
    });
    const original = jwe.ciphertext ?? '';
    const tampered = {
      ...jwe,
      ciphertext: `${original[0] === 'A' ? 'B' : 'A'}${original.slice(1)}`,
    };

    await expect(codec.decryptRequest(tampered)).rejects.toMatchObject({
      status: 400,
    });
  });

  it('rejects wrong algorithms, versions, unknown kids, and unprotected headers', async () => {
    const publicJwk = provider.getJwks().keys[0];
    const valid = await createJwe(publicJwk, { message: 'hi' });
    const decode = (value: string) =>
      JSON.parse(Buffer.from(value, 'base64url').toString('utf8'));
    const encode = (value: unknown) =>
      Buffer.from(JSON.stringify(value)).toString('base64url');

    const wrongVersion = await createJwe(
      publicJwk,
      { message: 'hi' },
      { v: 1 },
    );
    const wrongKid = await createJwe(
      publicJwk,
      { message: 'hi' },
      { kid: 'other' },
    );

    for (const jwe of [
      wrongVersion,
      wrongKid,
      { ...valid, unprotected: { kid: key.kid } },
      { ...valid, header: { kid: key.kid } },
      {
        ...valid,
        protected: encode({ ...decode(valid.protected ?? ''), zip: 'DEF' }),
      },
      {
        ...valid,
        protected: encode({
          ...decode(valid.protected ?? ''),
          alg: 'dir',
        }),
      },
    ]) {
      await expect(codec.decryptRequest(jwe)).rejects.toMatchObject({
        status: 400,
      });
    }
  });

  it('rejects plaintext above the configured limit', async () => {
    const limited = new JweCodecService(provider, configFor(key, 1_024));
    const publicJwk = provider.getJwks().keys[0];
    const large = await createJwe(publicJwk, {
      message: 'x'.repeat(2_000),
    });

    await expect(limited.decryptRequest(large)).rejects.toMatchObject({
      status: 400,
    });
  });
});
