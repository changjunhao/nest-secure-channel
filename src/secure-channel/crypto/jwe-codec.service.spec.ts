/*
 * 用途：用真实测试密钥验证 JWE 正常交换，以及密文/AAD 篡改、request ID 或响应密钥替换和明文超限都会被拒绝。
 * Purpose: Use real test keys to verify valid JWE exchanges and rejection of ciphertext/AAD tampering, request-ID or response-key substitution, and oversized plaintext.
 * 运行位置：Vitest 单元测试进程，不启动 HTTP 服务或 Redis。
 * Runtime: The Vitest unit-test process; no HTTP server or Redis is started.
 */
import { ConfigService } from '@nestjs/config';
import { base64url, flattenedDecrypt, generateKeyPair, exportJWK } from 'jose';
import { beforeEach, describe, expect, it } from 'vitest';
import { Environment } from '../../config/environment.js';
import {
  createEncryptedRequest,
  EncryptedTestRequest,
} from '../../../test/helpers/secure-channel-request.js';
import {
  generateTestKey,
  TestKey,
} from '../../../test/helpers/secure-channel-test-keys.js';
import { KeyProviderService } from '../keys/key-provider.service.js';
import {
  messageReceiptSchema,
  SecureRequestEnvelope,
} from '../secure-channel.schemas.js';
import { ChallengeResponse, StoredChallenge } from '../secure-channel.types.js';
import { JweCodecService } from './jwe-codec.service.js';
import { bytesEqual, createResponseAad } from './request-context.js';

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

describe('JweCodecService', () => {
  let key: TestKey;
  let provider: KeyProviderService;
  let codec: JweCodecService;
  let challenge: ChallengeResponse;
  let stored: StoredChallenge;
  let encrypted: EncryptedTestRequest;

  // 每个用例生成独立密钥、challenge 和合法加密请求，篡改用例只修改其中一个属性。
  // Generate fresh keys, a challenge, and a valid encrypted request for each case so tampering cases change only one property.
  beforeEach(async () => {
    key = await generateTestKey();
    provider = new KeyProviderService(configFor(key));
    await provider.onModuleInit();
    codec = new JweCodecService(provider, configFor(key));
    const issuedAt = Date.now();
    challenge = {
      nonce: 'A'.repeat(43),
      expiresAt: issuedAt + 60_000,
      kid: key.kid,
      audience: 'nest-secure-channel',
      alg: 'ECDH-ES',
      enc: 'A256GCM',
    };
    const record = {
      kid: key.kid,
      audience: challenge.audience,
      method: 'POST' as const,
      path: '/v1/secure-channel/messages' as const,
      issuedAt,
      expiresAt: challenge.expiresAt,
    };
    stored = { key: 'redis-key', raw: JSON.stringify(record), record };
    encrypted = await createEncryptedRequest(
      provider.getJwks().keys[0],
      challenge,
    );
  });

  it('decrypts a valid request and encrypts a bound response', async () => {
    expect(codec.readRequestKeyId(encrypted.envelope)).toBe(key.kid);
    const request = await codec.decryptRequest(encrypted.envelope, stored);
    expect(request.payload).toEqual({ message: 'sensitive payload' });

    const jwe = await codec.encryptResponse(
      { accepted: true, receivedAt: new Date().toISOString() },
      request,
    );
    const result = await flattenedDecrypt(jwe, encrypted.responsePrivateKey, {
      keyManagementAlgorithms: ['ECDH-ES'],
      contentEncryptionAlgorithms: ['A256GCM'],
    });
    expect(
      bytesEqual(
        result.additionalAuthenticatedData,
        createResponseAad(request.responseContext),
      ),
    ).toBe(true);
    expect(
      messageReceiptSchema.parse(
        JSON.parse(new TextDecoder().decode(result.plaintext)),
      ),
    ).toMatchObject({ accepted: true });
  });

  it('rejects ciphertext and AAD tampering', async () => {
    const original = encrypted.envelope.jwe.ciphertext;
    const replacement = original[0] === 'A' ? 'B' : 'A';
    const tampered: SecureRequestEnvelope = {
      ...encrypted.envelope,
      jwe: {
        ...encrypted.envelope.jwe,
        ciphertext: `${replacement}${original.slice(1)}`,
      },
    };
    await expect(codec.decryptRequest(tampered, stored)).rejects.toMatchObject({
      status: 400,
    });

    const wrongAad = {
      ...encrypted.envelope,
      jwe: {
        ...encrypted.envelope.jwe,
        aad: base64url.encode(new TextEncoder().encode('["wrong"]')),
      },
    };
    await expect(codec.decryptRequest(wrongAad, stored)).rejects.toMatchObject({
      status: 400,
    });
  });

  it('rejects request ID and response key substitution', async () => {
    const wrongRequestId = {
      ...encrypted.envelope,
      requestId: 'B'.repeat(22),
    };
    await expect(
      codec.decryptRequest(wrongRequestId, stored),
    ).rejects.toMatchObject({ status: 400 });

    const other = await generateKeyPair('ECDH-ES', { crv: 'P-256' });
    const wrongResponseKey = {
      ...encrypted.envelope,
      responseKey: (await exportJWK(
        other.publicKey,
      )) as SecureRequestEnvelope['responseKey'],
    };
    await expect(
      codec.decryptRequest(wrongResponseKey, stored),
    ).rejects.toMatchObject({ status: 400 });
  });

  it('rejects plaintext above the configured limit', async () => {
    const limited = new JweCodecService(provider, configFor(key, 1_024));
    const large = await createEncryptedRequest(
      provider.getJwks().keys[0],
      challenge,
      'x'.repeat(2_000),
    );

    await expect(
      limited.decryptRequest(large.envelope, stored),
    ).rejects.toMatchObject({ status: 400 });
  });
});
