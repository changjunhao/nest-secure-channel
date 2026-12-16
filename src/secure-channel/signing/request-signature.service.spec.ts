/*
 * 用途：验证签名头解析、时间窗边界、未知 kid 与篡改请求的稳定错误码。
 * Purpose: Verify signature header parsing, timestamp window boundaries, unknown kids, and stable error codes for tampered requests.
 * 运行位置：Vitest 单元测试进程，使用真实 HMAC 和测试时钟。
 * Runtime: The Vitest unit-test process with real HMAC and a fake clock.
 */
import { ConfigService } from '@nestjs/config';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Environment } from '../../config/environment.js';
import {
  SIGNATURE_HEADERS,
  computeSignature,
  createSignatureBase,
  hashBody,
} from './signature.js';
import { RequestSignatureService } from './request-signature.service.js';
import { SigningKeyService } from './signing-key.service.js';

const kid = 'test-kid';
const secret = Buffer.alloc(32, 7);
const audience = 'nest-secure-channel';
const tolerance = 60_000;
const now = 1_700_000_000_000;

const config = {
  getOrThrow: (name: string) =>
    ({
      SECURE_CHANNEL_AUDIENCE: audience,
      SECURE_CHANNEL_TIMESTAMP_TOLERANCE_MS: tolerance,
    })[name],
} as unknown as ConfigService<Environment, true>;

/** 构造合法签名请求头，测试可覆盖单个字段模拟篡改。/ Build valid signature headers; tests can override one field to simulate tampering. */
function signedInput(
  overrides: {
    method?: string;
    target?: string;
    rawBody?: Uint8Array;
    timestamp?: number;
    nonce?: string;
    kid?: string;
    signature?: string;
  } = {},
) {
  const method = overrides.method ?? 'POST';
  const target = overrides.target ?? '/v1/examples/messages';
  const rawBody = overrides.rawBody ?? Buffer.from('{"message":"hi"}');
  const timestamp = String(overrides.timestamp ?? now);
  const nonce = overrides.nonce ?? 'N'.repeat(22);
  const signingKid = overrides.kid ?? kid;
  const base = createSignatureBase({
    audience,
    kid: signingKid,
    timestamp,
    nonce,
    method,
    target,
    bodyDigest: hashBody(rawBody),
  });
  const signature = overrides.signature ?? computeSignature(secret, base);
  return {
    method,
    target,
    rawBody,
    headers: {
      [SIGNATURE_HEADERS.kid]: signingKid,
      [SIGNATURE_HEADERS.timestamp]: timestamp,
      [SIGNATURE_HEADERS.nonce]: nonce,
      [SIGNATURE_HEADERS.signature]: signature,
    },
  };
}

describe('RequestSignatureService', () => {
  let service: RequestSignatureService;

  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(now);
    const keys = new SigningKeyService({
      getOrThrow: () =>
        JSON.stringify([{ kid, secret: secret.toString('base64url') }]),
    } as unknown as ConfigService<Environment, true>);
    keys.onModuleInit();
    service = new RequestSignatureService(keys, config);
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('accepts a valid request and exposes parsed context', () => {
    const input = signedInput();

    expect(service.verify(input)).toEqual({
      kid,
      timestamp: now,
      nonce: 'N'.repeat(22),
      method: 'POST',
      target: '/v1/examples/messages',
    });
  });

  it('rejects missing or malformed headers with SIGNATURE_REQUIRED', () => {
    for (const headers of [
      {},
      { ...signedInput().headers, [SIGNATURE_HEADERS.kid]: 'bad kid!' },
      { ...signedInput().headers, [SIGNATURE_HEADERS.timestamp]: '123' },
      { ...signedInput().headers, [SIGNATURE_HEADERS.nonce]: 'short' },
      { ...signedInput().headers, [SIGNATURE_HEADERS.signature]: 'short' },
      { ...signedInput().headers, [SIGNATURE_HEADERS.kid]: ['a', 'b'] },
    ]) {
      expect(() => service.verify({ ...signedInput(), headers })).toThrowError(
        expect.objectContaining({ status: 401 }),
      );
      try {
        service.verify({ ...signedInput(), headers });
      } catch (error) {
        expect(
          (error as { getResponse: () => unknown }).getResponse(),
        ).toMatchObject({
          code: 'SIGNATURE_REQUIRED',
        });
      }
    }
  });

  it('enforces timestamp window boundaries', () => {
    expect(() =>
      service.verify(signedInput({ timestamp: now - tolerance })),
    ).not.toThrow();
    expect(() =>
      service.verify(signedInput({ timestamp: now + tolerance })),
    ).not.toThrow();
    for (const timestamp of [now - tolerance - 1, now + tolerance + 1]) {
      expect(() => service.verify(signedInput({ timestamp }))).toThrowError(
        expect.objectContaining({ status: 401 }),
      );
    }
  });

  it('folds unknown kids and tampering into SIGNATURE_INVALID', () => {
    const unknown = {
      ...signedInput(),
      headers: { ...signedInput().headers, [SIGNATURE_HEADERS.kid]: 'other' },
    };
    const tamperedBody = {
      ...signedInput(),
      rawBody: Buffer.from('{"message":"tampered"}'),
    };
    const tamperedTarget = {
      ...signedInput(),
      target: '/v1/examples/orders',
    };
    const tamperedMethod = { ...signedInput(), method: 'GET' };

    for (const input of [
      unknown,
      tamperedBody,
      tamperedTarget,
      tamperedMethod,
    ]) {
      try {
        service.verify(input);
        throw new Error('Expected verification to fail');
      } catch (error) {
        const response = (
          error as { getResponse?: () => unknown }
        ).getResponse?.();
        expect(response).toMatchObject({ code: 'SIGNATURE_INVALID' });
      }
    }
  });
});
