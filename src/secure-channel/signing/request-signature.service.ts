/*
 * 用途：解析签名请求头、校验时间戳窗口，并基于原始请求体字节执行 HMAC-SHA256 验签。
 * Purpose: Parse signature headers, validate the timestamp window, and verify HMAC-SHA256 over the raw request body bytes.
 * 运行位置：NestJS 服务端 ChannelSecurityGuard 内，先于 JWE 解密、Redis 消费和业务处理。
 * Runtime: Inside the NestJS ChannelSecurityGuard, before JWE decryption, Redis consumption, and business handling.
 */
import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Environment } from '../../config/environment.js';
import {
  signatureExpired,
  signatureInvalid,
  signatureRequired,
} from '../secure-channel.errors.js';
import { signatureHeadersSchema } from '../secure-channel.schemas.js';
import {
  SIGNATURE_HEADERS,
  createSignatureBase,
  hashBody,
  verifySignature,
} from './signature.js';
import { SigningKeyService } from './signing-key.service.js';

/** 验签输入：HTTP 方法、原始请求目标、请求头与原始请求体。/ Verification input: HTTP method, raw request target, headers, and raw body. */
export interface VerifySignatureInput {
  method: string;
  target: string;
  headers: Record<string, string | string[] | undefined>;
  rawBody?: Uint8Array;
}

/** 验签通过后的可信上下文，由 Guard 补充档位后挂到请求上。/ Trusted context after verification; the guard adds the tier and attaches it to the request. */
export interface VerifiedSignature {
  kid: string;
  timestamp: number;
  nonce: string;
  method: string;
  target: string;
}

/**
 * 请求签名校验服务。只负责完整性与新鲜度校验，不做客户端身份认证。
 * Request signature verification service. It only verifies integrity and freshness; it does not authenticate client identity.
 */
@Injectable()
export class RequestSignatureService {
  private readonly audience: string;
  private readonly toleranceMs: number;

  /**
   * @param keys 按 kid 提供 HMAC 密钥的密钥环。/ Key ring supplying HMAC secrets by kid.
   * @param config 提供 audience 与时间戳容差的配置。/ Configuration supplying audience and timestamp tolerance.
   */
  constructor(
    private readonly keys: SigningKeyService,
    config: ConfigService<Environment, true>,
  ) {
    this.audience = config.getOrThrow('SECURE_CHANNEL_AUDIENCE');
    this.toleranceMs = config.getOrThrow(
      'SECURE_CHANNEL_TIMESTAMP_TOLERANCE_MS',
    );
  }

  /**
   * 按固定顺序校验签名：头结构 → 时间窗 → 密钥查找 → 原始 body 摘要与 HMAC。
   * Verify in fixed order: header shape → timestamp window → key lookup → raw body digest and HMAC.
   * @param input HTTP 方法、原始请求目标、请求头与原始请求体。/ HTTP method, raw request target, headers, and raw body.
   * @returns 验签通过的上下文字段。/ Context fields that passed verification.
   * @throws 缺失或畸形头抛 401 SIGNATURE_REQUIRED，超窗抛 SIGNATURE_EXPIRED，其余失败统一抛 SIGNATURE_INVALID。
   * Throws 401 SIGNATURE_REQUIRED for missing/malformed headers, SIGNATURE_EXPIRED for an out-of-window timestamp, and a unified SIGNATURE_INVALID for all other failures.
   */
  verify(input: VerifySignatureInput): VerifiedSignature {
    const pick = (name: string): string | undefined => {
      const value = input.headers[name];
      return typeof value === 'string' ? value : undefined;
    };

    const parsed = signatureHeadersSchema.safeParse({
      kid: pick(SIGNATURE_HEADERS.kid),
      timestamp: pick(SIGNATURE_HEADERS.timestamp),
      nonce: pick(SIGNATURE_HEADERS.nonce),
      signature: pick(SIGNATURE_HEADERS.signature),
    });
    if (!parsed.success) {
      throw signatureRequired();
    }

    const { kid, timestamp, nonce, signature } = parsed.data;
    const timestampMs = Number(timestamp);
    if (Math.abs(Date.now() - timestampMs) > this.toleranceMs) {
      throw signatureExpired();
    }

    const secret = this.keys.getSecret(kid);
    if (!secret) {
      throw signatureInvalid();
    }

    const base = createSignatureBase({
      audience: this.audience,
      kid,
      timestamp,
      nonce,
      method: input.method,
      target: input.target,
      bodyDigest: hashBody(input.rawBody),
    });
    if (!verifySignature(secret, base, signature)) {
      throw signatureInvalid();
    }

    return {
      kid,
      timestamp: timestampMs,
      nonce,
      method: input.method,
      target: input.target,
    };
  }
}
