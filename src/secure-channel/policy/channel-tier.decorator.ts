/*
 * 用途：提供 @SignedChannel、@EncryptedChannel、@PublicChannel 路由装饰器组合，把分档、HTTPS 检查、限流和 Guard 绑定到路由。
 * Purpose: Provide @SignedChannel, @EncryptedChannel, and @PublicChannel route decorator compositions binding tier metadata, HTTPS checks, throttling, and guards to routes.
 * 运行位置：NestJS 控制器类或方法声明处。
 * Runtime: NestJS controller class or method declarations.
 */
import { applyDecorators, SetMetadata, UseGuards } from '@nestjs/common';
import { SkipThrottle, ThrottlerGuard } from '@nestjs/throttler';
import { ChannelSecurityGuard } from '../channel-security.guard.js';
import { SecureTransportGuard } from '../secure-transport.guard.js';
import { CHANNEL_TIER_METADATA } from './channel-tier.js';

/**
 * 默认档：明文 JSON + 请求头签名；先 HTTPS 检查，再限流，最后验签/消费。
 * Default tier: plaintext JSON with header signatures; HTTPS check, throttling, then signature verification/consumption.
 * @returns 组合装饰器。/ Composed decorator.
 */
export const SignedChannel = () =>
  applyDecorators(
    SetMetadata(CHANNEL_TIER_METADATA, 'signed'),
    UseGuards(SecureTransportGuard, ThrottlerGuard, ChannelSecurityGuard),
    SkipThrottle({ sealed: true }),
  );

/**
 * 加密档：敏感接口的请求体使用 JWE，同样必须带合法签名头；限流使用 sealed 桶。
 * Encrypted tier: sensitive endpoint request bodies use JWE and still require valid signature headers; throttling uses the sealed bucket.
 * @returns 组合装饰器。/ Composed decorator.
 */
export const EncryptedChannel = () =>
  applyDecorators(
    SetMetadata(CHANNEL_TIER_METADATA, 'encrypted'),
    UseGuards(SecureTransportGuard, ThrottlerGuard, ChannelSecurityGuard),
    SkipThrottle({ signed: true }),
  );

/**
 * 公开档：显式声明无需签名，仅执行生产环境 HTTPS 检查。
 * Public tier: explicitly declared as unsigned, with only the production HTTPS check.
 * @returns 组合装饰器。/ Composed decorator.
 */
export const PublicChannel = () =>
  applyDecorators(
    SetMetadata(CHANNEL_TIER_METADATA, 'public'),
    UseGuards(SecureTransportGuard),
  );
