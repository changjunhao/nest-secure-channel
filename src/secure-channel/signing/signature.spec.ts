/*
 * 用途：用黄金向量固化规范化签名串与 HMAC 结果，并验证篡改字段和长度不符都会失败。
 * Purpose: Lock the canonical signature base and HMAC result with golden vectors, and verify tampered fields or length mismatches fail.
 * 运行位置：Vitest 单元测试进程，不启动 HTTP 服务或 Redis。
 * Runtime: The Vitest unit-test process; no HTTP server or Redis is started.
 */
import { describe, expect, it } from 'vitest';
import {
  computeSignature,
  createSignatureBase,
  hashBody,
  verifySignature,
} from './signature.js';

const secret = Buffer.from('A'.repeat(43), 'base64url');
const baseContext = {
  audience: 'nest-secure-channel',
  kid: 'k1',
  timestamp: '1700000000000',
  nonce: 'B'.repeat(22),
  method: 'POST',
  target: '/v1/examples/messages?x=1',
  bodyDigest: 'AVq9f1zFei3ZS3WQ8ErYCEJzkF7jPsXOvq5iJ2qX-GI',
};

describe('request signature primitives', () => {
  it('produces the stable golden canonical string and HMAC signature', () => {
    const base = createSignatureBase(baseContext);
    expect(new TextDecoder().decode(base)).toBe(
      '["nest-secure-channel/signature",1,"nest-secure-channel","k1","1700000000000","BBBBBBBBBBBBBBBBBBBBBB","POST","/v1/examples/messages?x=1","AVq9f1zFei3ZS3WQ8ErYCEJzkF7jPsXOvq5iJ2qX-GI"]',
    );
    expect(computeSignature(secret, base)).toBe(
      '6T9l3Let-NWnM-rpROtQMcO3vgSt2PeS9E9guadKMpk',
    );
    expect(
      verifySignature(
        secret,
        base,
        '6T9l3Let-NWnM-rpROtQMcO3vgSt2PeS9E9guadKMpk',
      ),
    ).toBe(true);
  });

  it('hashes raw body bytes and treats missing body as empty', () => {
    expect(hashBody(Buffer.from('{"a":1}'))).toBe(baseContext.bodyDigest);
    expect(hashBody(undefined)).toBe(
      '47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU',
    );
    expect(hashBody(Buffer.alloc(0))).toBe(hashBody(undefined));
  });

  it('fails verification when any signed field or body changes', () => {
    const base = createSignatureBase(baseContext);
    const signature = computeSignature(secret, base);

    expect(
      verifySignature(
        secret,
        createSignatureBase({ ...baseContext, method: 'GET' }),
        signature,
      ),
    ).toBe(false);
    expect(
      verifySignature(
        secret,
        createSignatureBase({ ...baseContext, target: '/v1/examples/orders' }),
        signature,
      ),
    ).toBe(false);
    expect(
      verifySignature(
        secret,
        createSignatureBase({ ...baseContext, nonce: 'C'.repeat(22) }),
        signature,
      ),
    ).toBe(false);
    expect(verifySignature(secret, base, signature.slice(0, 42))).toBe(false);
    expect(verifySignature(Buffer.alloc(32, 1), base, signature)).toBe(false);
  });
});
