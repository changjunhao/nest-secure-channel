/*
 * 用途：在启动时解析并校验签名档 HMAC 密钥环，按 kid 提供验签密钥且不暴露密钥值。
 * Purpose: Parse and validate the signed-tier HMAC key ring at startup, supplying verification keys by kid without exposing secret values.
 * 运行位置：NestJS 服务端模块初始化及验签阶段。
 * Runtime: NestJS server module initialization and signature verification.
 */
import { Injectable, OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { z } from 'zod';
import { Environment } from '../../config/environment.js';

/**
 * 单条签名密钥配置；secret 为 Base64URL 编码，解码后至少 32 字节。
 * Single signing key entry; secret is Base64URL encoded and decodes to at least 32 bytes.
 */
const signingKeySchema = z
  .object({
    kid: z.string().regex(/^[A-Za-z0-9_-]{1,64}$/),
    secret: z.base64url(),
  })
  .strict();

/** 密钥环允许 1–4 个 kid，便于轮换期同时接受新旧密钥。/ The key ring allows 1–4 kids so new and old keys are accepted during rotation. */
const signingKeyRingSchema = z.array(signingKeySchema).min(1).max(4);

/**
 * 管理签名密钥环。对称密钥不会发布到发现文档，只通过 kid 对客户端标识密钥版本。
 * Manage the signing key ring. Symmetric secrets are never published in the discovery document; kids only identify key versions to clients.
 */
@Injectable()
export class SigningKeyService implements OnModuleInit {
  private readonly secrets = new Map<string, Buffer>();

  /**
   * @param config 提供 SECURE_CHANNEL_SIGNING_KEYS_JSON 的配置服务。/ Configuration service supplying SECURE_CHANNEL_SIGNING_KEYS_JSON.
   */
  constructor(private readonly config: ConfigService<Environment, true>) {}

  /**
   * 解析并校验密钥环；非法 JSON、重复 kid 或过短密钥都会阻止应用启动。
   * Parse and validate the key ring; invalid JSON, duplicate kids, or short secrets prevent application startup.
   * @returns 密钥环加载完成。/ Completes after the key ring is loaded.
   * @throws 配置非法时抛出错误。/ Throws when configuration is invalid.
   */
  onModuleInit(): void {
    let input: unknown;
    try {
      input = JSON.parse(
        this.config.getOrThrow('SECURE_CHANNEL_SIGNING_KEYS_JSON'),
      );
    } catch {
      throw new Error('SECURE_CHANNEL_SIGNING_KEYS_JSON must be valid JSON');
    }

    const entries = signingKeyRingSchema.parse(input);
    for (const entry of entries) {
      const secret = Buffer.from(entry.secret, 'base64url');
      if (secret.length < 32) {
        throw new Error(
          'Secure channel signing keys must decode to at least 32 bytes',
        );
      }
      if (this.secrets.has(entry.kid)) {
        throw new Error('Secure channel signing key IDs are duplicated');
      }
      this.secrets.set(entry.kid, secret);
    }
  }

  /**
   * 按 kid 获取验签密钥；未知 kid 返回 undefined，由调用方折叠为统一认证失败。
   * Look up a verification key by kid; unknown kids return undefined so the caller can fold failures into one authentication error.
   * @param kid 请求头声明的签名密钥 id。/ Signing key ID declared by the request header.
   * @returns 密钥字节；未知 kid 时为 undefined。/ Key bytes, or undefined for an unknown kid.
   */
  getSecret(kid: string): Buffer | undefined {
    return this.secrets.get(kid);
  }

  /**
   * 返回当前接受的 kid 列表，供发现文档与轮换展示；永不返回 secret。
   * Return the currently accepted kid list for discovery and rotation display; secrets are never returned.
   * @returns 接受的 kid 数组。/ Array of accepted kids.
   */
  getAcceptedKids(): string[] {
    return [...this.secrets.keys()];
  }
}
