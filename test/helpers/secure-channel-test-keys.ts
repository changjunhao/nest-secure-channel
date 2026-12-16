/*
 * 用途：为每个测试动态生成独立 P-256 密钥和指纹，避免把固定私钥写入源码。
 * Purpose: Generate an independent P-256 key and thumbprint for each test, avoiding fixed private keys in source code.
 * 运行位置：Vitest 单元和 e2e 测试进程。
 * Runtime: Vitest unit and e2e test processes.
 */
import { randomBytes } from 'node:crypto';
import { calculateJwkThumbprint, exportJWK, generateKeyPair, JWK } from 'jose';

/**
 * 测试私钥及 kid。d 是动态生成的测试私钥字段，只能存在于测试进程和隔离测试配置中。
 * Test private key and its kid. d is a dynamically generated private field confined to the test process and isolated test configuration.
 */
export interface TestKey {
  kid: string;
  jwk: JWK & {
    kty: 'EC';
    crv: 'P-256';
    x: string;
    y: string;
    d: string;
    kid: string;
    alg: 'ECDH-ES';
    use: 'enc';
  };
}

/**
 * 生成可导出的临时测试密钥，计算 SHA-256 JWK thumbprint，并补齐算法和用途字段。
 * Generate an exportable ephemeral test key, calculate its SHA-256 JWK thumbprint, and add algorithm and usage fields.
 * @returns 仅用于当前测试的私钥 JWK 和 kid。/ Private JWK and kid used only by the current test.
 */
export async function generateTestKey(): Promise<TestKey> {
  const { privateKey } = await generateKeyPair('ECDH-ES', {
    crv: 'P-256',
    extractable: true,
  });
  const exported = await exportJWK(privateKey);
  const kid = await calculateJwkThumbprint(exported, 'sha256');
  const jwk = {
    ...exported,
    kid,
    alg: 'ECDH-ES',
    use: 'enc',
  } as TestKey['jwk'];

  return { kid, jwk };
}

/** 测试签名密钥：kid 标识版本，secret 为 Base64URL 编码的 32 字节共享密钥。/ Test signing key: kid identifies the version and secret is a Base64URL-encoded 32-byte shared key. */
export interface TestSigningKey {
  kid: string;
  secret: string;
}

/**
 * 生成仅用于当前测试的 HMAC 签名密钥。
 * Generate an HMAC signing key used only by the current test.
 * @param kid 可选密钥标识。/ Optional key identifier.
 * @returns 测试签名密钥配置。/ Test signing key configuration.
 */
export function generateTestSigningKey(
  kid = 'test-signing-key',
): TestSigningKey {
  return { kid, secret: randomBytes(32).toString('base64url') };
}
