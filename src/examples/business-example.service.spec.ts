/*
 * 用途：验证演示登录、Authorization 令牌校验和业务幂等行为，不启动安全通道或 Redis。
 * Purpose: Verify demo login, Authorization token validation, and business idempotency without starting the secure channel or Redis.
 * 运行位置：Vitest 单元测试进程。
 * Runtime: Vitest unit-test process.
 */
import { ConflictException, UnauthorizedException } from '@nestjs/common';
import { describe, expect, it } from 'vitest';
import {
  BusinessExampleService,
  DEMO_EMAIL,
  DEMO_PASSWORD,
} from './business-example.service.js';

describe('BusinessExampleService', () => {
  it('issues a token for the demo login and rejects other credentials', () => {
    const service = new BusinessExampleService();

    expect(
      service.handle({
        action: 'login',
        email: DEMO_EMAIL,
        password: DEMO_PASSWORD,
      }),
    ).toMatchObject({
      action: 'login',
      tokenType: 'Bearer',
      expiresIn: 300,
    });
    expect(() =>
      service.handle({
        action: 'login',
        email: DEMO_EMAIL,
        password: 'incorrect',
      }),
    ).toThrow(UnauthorizedException);
  });

  it('returns the original order for an idempotent retry', () => {
    const service = new BusinessExampleService();
    const login = service.handle({
      action: 'login',
      email: DEMO_EMAIL,
      password: DEMO_PASSWORD,
    });
    if (login.action !== 'login') throw new Error('Expected login response');
    const request = {
      action: 'create-order' as const,
      idempotencyKey: '4d4ba1a9-fcf6-45f0-a967-ced7e655f2d2',
      amount: 12_900,
      currency: 'CNY' as const,
    };

    const created = service.handle(request, login.accessToken);
    const repeated = service.handle(request, login.accessToken);

    expect(created).toMatchObject({
      action: 'create-order',
      status: 'created',
      idempotentReplay: false,
    });
    expect(repeated).toEqual({ ...created, idempotentReplay: true });
  });

  it('rejects a missing or invalid token and reuse of a key for a different order', () => {
    const service = new BusinessExampleService();
    const login = service.handle({
      action: 'login',
      email: DEMO_EMAIL,
      password: DEMO_PASSWORD,
    });
    if (login.action !== 'login') throw new Error('Expected login response');
    const request = {
      action: 'create-order' as const,
      idempotencyKey: '4d4ba1a9-fcf6-45f0-a967-ced7e655f2d2',
      amount: 12_900,
      currency: 'CNY' as const,
    };

    expect(() => service.handle(request)).toThrow(UnauthorizedException);
    expect(() => service.handle(request, 'A'.repeat(43))).toThrow(
      UnauthorizedException,
    );
    service.handle(request, login.accessToken);
    expect(() =>
      service.handle({ ...request, amount: 12_901 }, login.accessToken),
    ).toThrow(ConflictException);
  });
});
