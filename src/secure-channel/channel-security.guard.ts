/*
 * 用途：按路由档位执行唯一安全流水线：解析元数据 → 验签 → 加密档解密 → Redis 原子消费 nonce → 放行业务。
 * Purpose: Execute the single security pipeline by route tier: resolve metadata → verify signature → decrypt encrypted tier → atomically consume nonce in Redis → allow business handling.
 * 运行位置：NestJS 服务端 Guard 阶段，位于 SecureTransportGuard 和 ThrottlerGuard 之后、管道与控制器之前。
 * Runtime: NestJS guard stage, after SecureTransportGuard and ThrottlerGuard and before pipes and controllers.
 * 安全不变量：验签失败不解密、解密失败不消费、未通过校验的请求不触碰 Redis、消费先于业务副作用且业务失败不回滚。
 * Security invariants: failed verification never decrypts, failed decryption never consumes, invalid requests never touch Redis, and consumption precedes business side effects without rollback.
 */
import { CanActivate, ExecutionContext, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { NodeRequest } from '@nestjs/platform-node';
import { JweCodecService } from './crypto/jwe-codec.service.js';
import {
  CHANNEL_TIER_METADATA,
  DEFAULT_CHANNEL_TIER,
} from './policy/channel-tier.js';
import { ReplayProtectionService } from './replay/replay-protection.service.js';
import { signatureInvalid } from './secure-channel.errors.js';
import { RequestSignatureService } from './signing/request-signature.service.js';
import { ChannelTier, VerifiedChannelContext } from './secure-channel.types.js';

/** 挂载验签上下文的请求扩展；业务层可读取 kid 等非敏感标识。/ Request extension carrying verified context; business code may read non-sensitive identifiers such as kid. */
export interface ChannelAuthenticatedRequest extends NodeRequest {
  verifiedChannelContext?: VerifiedChannelContext;
}

/**
 * 分档请求安全守卫。所有签名、解密、防重放和顺序约束集中在此处。
 * Tiered request security guard. All signature, decryption, replay-protection, and ordering constraints live here.
 */
@Injectable()
export class ChannelSecurityGuard implements CanActivate {
  /**
   * @param reflector 读取方法/类上的档位元数据。/ Reads tier metadata from handler/class.
   * @param signatures 验签服务。/ Signature verification service.
   * @param replay 防重放服务。/ Replay protection service.
   * @param codec 加密档 JWE 解密服务。/ Encrypted-tier JWE decryption service.
   */
  constructor(
    private readonly reflector: Reflector,
    private readonly signatures: RequestSignatureService,
    private readonly replay: ReplayProtectionService,
    private readonly codec: JweCodecService,
  ) {}

  /**
   * 按档位执行安全校验，并在加密档将请求体替换为解密后的明文 payload。
   * Enforce security checks by tier and replace the request body with decrypted plaintext on the encrypted tier.
   * @param context 当前 NestJS 执行上下文。/ Current NestJS execution context.
   * @returns 允许进入管道和业务处理时为 true。/ True to proceed to pipes and business handling.
   * @throws 签名、解密或重放失败时抛出稳定 401/400/503 异常。/ Throws stable 401/400/503 exceptions on signature, decryption, or replay failures.
   */
  async canActivate(context: ExecutionContext): Promise<boolean> {
    const tier =
      this.reflector.getAllAndOverride<ChannelTier>(CHANNEL_TIER_METADATA, [
        context.getHandler(),
        context.getClass(),
      ]) ?? DEFAULT_CHANNEL_TIER;

    if (tier === 'public') {
      return true;
    }

    const request = context
      .switchToHttp()
      .getRequest<ChannelAuthenticatedRequest>();
    const target = request.originalUrl ?? request.url ?? '';
    const method = request.method;
    if (!target.startsWith('/') || !method) {
      throw signatureInvalid();
    }

    // 原始 body 缺失时 fail-closed，绝不能因为 rawBody 未采集就跳过摘要校验。
    // Fail closed when the raw body is missing; never skip digest verification because rawBody was not captured.
    const hasDeclaredBody =
      (request.headers['content-length'] !== undefined &&
        request.headers['content-length'] !== '0') ||
      request.headers['transfer-encoding'] !== undefined;
    if (hasDeclaredBody && request.rawBody === undefined) {
      throw signatureInvalid();
    }

    // 1. 验签：对原始请求目标与原始 body 字节校验，失败时不触碰 Redis 也不解密。
    // 1. Verify signature over the raw target and raw body bytes; failures touch neither Redis nor decryption.
    const verified = this.signatures.verify({
      method,
      target,
      headers: request.headers,
      rawBody: request.rawBody,
    });

    // 2. 加密档：验签通过后才做 JWE 认证解密，并在消费前校验明文 Schema。
    // 2. Encrypted tier: decrypt JWE only after signature verification, validating plaintext schema before consumption.
    if (tier === 'encrypted') {
      const payload = await this.codec.decryptRequest(request.body);
      await this.replay.consume(verified.nonce);
      request.body = payload;
      request.verifiedChannelContext = { ...verified, tier };
      return true;
    }

    // 3. 默认签名档：验签通过后原子消费 nonce，再放行到管道与业务。
    // 3. Default signed tier: atomically consume the nonce after verification, then proceed to pipes and business handling.
    await this.replay.consume(verified.nonce);
    request.verifiedChannelContext = { ...verified, tier };
    return true;
  }
}
