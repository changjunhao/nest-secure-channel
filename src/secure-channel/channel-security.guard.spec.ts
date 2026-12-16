/*
 * 用途：用 mock 协作者验证分档安全顺序、失败不消费 nonce、公开档旁路和加密档请求体替换。
 * Purpose: Use mocked collaborators to verify tiered security ordering, no nonce consumption on failure, public bypass, and encrypted-tier body replacement.
 * 运行位置：Vitest 单元测试进程，不执行真实 HMAC、JWE 或 Redis 操作。
 * Runtime: The Vitest unit-test process; no real HMAC, JWE, or Redis operations are performed.
 */
import { ExecutionContext, UnauthorizedException } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ChannelSecurityGuard } from './channel-security.guard.js';
import { JweCodecService } from './crypto/jwe-codec.service.js';
import { ReplayProtectionService } from './replay/replay-protection.service.js';
import { signatureInvalid } from './secure-channel.errors.js';
import { RequestSignatureService } from './signing/request-signature.service.js';
import { ChannelTier } from './secure-channel.types.js';

const verified = {
  kid: 'k1',
  timestamp: 1_700_000_000_000,
  nonce: 'N'.repeat(22),
  method: 'POST',
  target: '/v1/examples/orders',
};

/** 构造最小可用的 HTTP 执行上下文替身。/ Build a minimal HTTP execution-context double. */
function contextFor(
  tier: ChannelTier | undefined,
  requestOverrides: Record<string, unknown> = {},
) {
  const handler = vi.fn();
  const controller = class TestController {};
  const request: Record<string, unknown> & {
    method: string;
    originalUrl: string;
    url: string;
    headers: Record<string, string | string[] | undefined>;
    rawBody?: Buffer;
    body?: unknown;
    verifiedChannelContext?: unknown;
  } = {
    method: 'POST',
    originalUrl: '/v1/examples/orders',
    url: '/v1/examples/orders',
    headers: {},
    rawBody: Buffer.from('{"action":"create-order"}'),
    body: { action: 'create-order' },
    ...requestOverrides,
  };
  const reflector = {
    getAllAndOverride: vi.fn().mockReturnValue(tier),
  } as unknown as Reflector;
  const signatures = { verify: vi.fn().mockReturnValue(verified) };
  const replay = { consume: vi.fn().mockResolvedValue(undefined) };
  const codec = { decryptRequest: vi.fn() };
  const guard = new ChannelSecurityGuard(
    reflector,
    signatures as unknown as RequestSignatureService,
    replay as unknown as ReplayProtectionService,
    codec as unknown as JweCodecService,
  );
  const context = {
    getHandler: () => handler,
    getClass: () => controller,
    switchToHttp: () => ({ getRequest: () => request }),
  } as unknown as ExecutionContext;
  return { guard, context, request, signatures, replay, codec };
}

describe('ChannelSecurityGuard', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('verifies then consumes for the signed tier and attaches context', async () => {
    const { guard, context, request, signatures, replay, codec } =
      contextFor('signed');

    await expect(guard.canActivate(context)).resolves.toBe(true);
    expect(signatures.verify).toHaveBeenCalledWith({
      method: 'POST',
      target: '/v1/examples/orders',
      headers: request.headers,
      rawBody: request.rawBody,
    });
    expect(codec.decryptRequest).not.toHaveBeenCalled();
    expect(signatures.verify.mock.invocationCallOrder[0]).toBeLessThan(
      replay.consume.mock.invocationCallOrder[0],
    );
    expect(request.verifiedChannelContext).toEqual({
      ...verified,
      tier: 'signed',
    });
  });

  it('defaults to the signed tier when no metadata is present', async () => {
    const { guard, context, replay } = contextFor(undefined);

    await expect(guard.canActivate(context)).resolves.toBe(true);
    expect(replay.consume).toHaveBeenCalledWith(verified.nonce);
  });

  it('bypasses all checks for public routes', async () => {
    const { guard, context, signatures, replay, codec } = contextFor('public');

    await expect(guard.canActivate(context)).resolves.toBe(true);
    expect(signatures.verify).not.toHaveBeenCalled();
    expect(replay.consume).not.toHaveBeenCalled();
    expect(codec.decryptRequest).not.toHaveBeenCalled();
  });

  it('does not consume or decrypt when signature verification fails', async () => {
    const { guard, context, signatures, replay, codec } =
      contextFor('encrypted');
    signatures.verify.mockImplementation(() => {
      throw signatureInvalid();
    });

    await expect(guard.canActivate(context)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    expect(codec.decryptRequest).not.toHaveBeenCalled();
    expect(replay.consume).not.toHaveBeenCalled();
  });

  it('does not consume when rawBody is missing for a declared body', async () => {
    const { guard, context, signatures, replay } = contextFor('signed', {
      rawBody: undefined,
      headers: { 'content-length': '12' },
    });

    await expect(guard.canActivate(context)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    expect(signatures.verify).not.toHaveBeenCalled();
    expect(replay.consume).not.toHaveBeenCalled();
  });

  it('decrypts before consuming on the encrypted tier and replaces the body', async () => {
    const { guard, context, request, signatures, replay, codec } = contextFor(
      'encrypted',
      {
        body: { protected: 'AA', iv: 'BA', ciphertext: 'CA', tag: 'DA' },
      },
    );
    const payload = { action: 'login', email: 'a@b.c', password: 'secret' };
    codec.decryptRequest.mockResolvedValue(payload);

    await expect(guard.canActivate(context)).resolves.toBe(true);
    expect(signatures.verify.mock.invocationCallOrder[0]).toBeLessThan(
      codec.decryptRequest.mock.invocationCallOrder[0],
    );
    expect(codec.decryptRequest.mock.invocationCallOrder[0]).toBeLessThan(
      replay.consume.mock.invocationCallOrder[0],
    );
    expect(request.body).toEqual(payload);
    expect(request.verifiedChannelContext).toEqual({
      ...verified,
      tier: 'encrypted',
    });
  });

  it('does not consume when encrypted decryption fails', async () => {
    const { guard, context, replay, codec } = contextFor('encrypted');
    codec.decryptRequest.mockRejectedValue(new Error('bad ciphertext'));

    await expect(guard.canActivate(context)).rejects.toThrow('bad ciphertext');
    expect(replay.consume).not.toHaveBeenCalled();
  });

  it('does not surface success when nonce consumption fails', async () => {
    const { guard, context, replay } = contextFor('signed');
    replay.consume.mockRejectedValue(signatureInvalid());

    await expect(guard.canActivate(context)).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
  });

  it('falls back to request.url when originalUrl is missing', async () => {
    const { guard, context, signatures } = contextFor('signed', {
      originalUrl: undefined,
    });

    await expect(guard.canActivate(context)).resolves.toBe(true);
    expect(signatures.verify).toHaveBeenCalledWith(
      expect.objectContaining({ target: '/v1/examples/orders' }),
    );
  });

  it('rejects non-rooted targets and missing methods without touching storage', async () => {
    const badTarget = contextFor('signed', {
      originalUrl: 'v1/examples/orders',
    });

    await expect(
      badTarget.guard.canActivate(badTarget.context),
    ).rejects.toBeInstanceOf(UnauthorizedException);
    expect(badTarget.signatures.verify).not.toHaveBeenCalled();
    expect(badTarget.replay.consume).not.toHaveBeenCalled();

    const missingMethod = contextFor('signed', { method: '' });

    await expect(
      missingMethod.guard.canActivate(missingMethod.context),
    ).rejects.toBeInstanceOf(UnauthorizedException);
    expect(missingMethod.signatures.verify).not.toHaveBeenCalled();
    expect(missingMethod.replay.consume).not.toHaveBeenCalled();
  });
});
