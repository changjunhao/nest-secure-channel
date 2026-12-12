/*
 * 用途：在启动时导入服务端 P-256 私钥环，计算 kid，并只向客户端发布公共 JWKS 字段。
 * Purpose: Import the server P-256 private-key ring at startup, compute key IDs, and publish only public JWKS fields to clients.
 * 运行位置：NestJS 服务端模块初始化及密钥查询阶段。
 * Runtime: NestJS server module initialization and key lookup.
 */
import { Injectable, OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  calculateJwkThumbprint,
  CryptoKey,
  importJWK,
  JWK,
  JSONWebKeySet,
} from 'jose';
import { z } from 'zod';
import { Environment } from '../../config/environment.js';

/**
 * 私钥配置的运行时契约。d 是 EC 私钥字段，必须保密；kid/alg/use 可选，因为服务会校验或补齐它们。
 * Runtime contract for private-key configuration. d is the EC private field and must remain secret; kid/alg/use are optional because the service validates or supplies them.
 */
const privateKeySchema = z
  .object({
    kty: z.literal('EC'),
    crv: z.literal('P-256'),
    x: z.base64url(),
    y: z.base64url(),
    d: z.base64url(),
    kid: z.string().min(1).optional(),
    alg: z.literal('ECDH-ES').optional(),
    use: z.literal('enc').optional(),
  })
  .strict();

/** 内部同时保存不可提取私钥和可公开 JWK，避免发布时意外暴露私钥材料。/ Keep an unextractable private key beside its public JWK so publication cannot accidentally expose private material. */
interface KeyEntry {
  privateKey: CryptoKey;
  publicJwk: JWK;
}

/**
 * 管理密钥轮换：活动密钥用于新 challenge，历史密钥仍可在配置环中解密存量请求。
 * Manage key rotation: new challenges reference the active key while previous keys can remain in the configured ring to decrypt existing requests.
 * JWE 不替代 TLS，也不提供客户端身份认证。/ JWE does not replace TLS or authenticate client identity.
 */
@Injectable()
export class KeyProviderService implements OnModuleInit {
  private readonly entries = new Map<string, KeyEntry>();
  private activeKid = '';

  /**
   * 接收包含私钥 JSON 和活动 kid 的已校验配置。
   * Receive validated configuration containing private-key JSON and the active kid.
   * @param config 应用配置服务。/ Application configuration service.
   */
  constructor(private readonly config: ConfigService<Environment, true>) {}

  /**
   * NestJS 在模块初始化时调用此钩子。任一密钥无效、重复或活动 kid 不匹配都会阻止应用正常启动。
   * NestJS calls this hook during module initialization. Any invalid, duplicate, or mismatched active key prevents normal application startup.
   * 私钥以 extractable: false 导入，降低被再次导出的风险，但环境变量中的原始配置仍须保密。
   * Private keys are imported with extractable: false to reduce re-export risk, but the original environment configuration must still remain secret.
   * @returns 密钥环完整加载后完成的 Promise。/ A Promise that resolves after the complete key ring is loaded.
   * @throws 配置 JSON、JWK、kid 或活动密钥无效时抛出错误。/ Throws when configuration JSON, a JWK, a kid, or the active key is invalid.
   */
  async onModuleInit(): Promise<void> {
    let input: unknown;
    try {
      input = JSON.parse(
        this.config.getOrThrow('SECURE_CHANNEL_PRIVATE_KEYS_JSON'),
      );
    } catch {
      throw new Error('SECURE_CHANNEL_PRIVATE_KEYS_JSON must be valid JSON');
    }

    const keys = z.array(privateKeySchema).min(1).max(4).parse(input);
    for (const jwk of keys) {
      const kid = await calculateJwkThumbprint(jwk, 'sha256');
      if ((jwk.kid && jwk.kid !== kid) || this.entries.has(kid)) {
        throw new Error('Secure channel key IDs are invalid or duplicated');
      }

      const completeJwk = {
        ...jwk,
        kid,
        alg: 'ECDH-ES',
        use: 'enc',
      } as const;
      const privateKey = await importJWK(completeJwk, 'ECDH-ES', {
        extractable: false,
      });
      // 明确逐个挑选公共字段，不能展开 completeJwk，否则会把 d 发布到 JWKS。
      // Select public fields explicitly; spreading completeJwk here would publish d in JWKS.
      const publicJwk: JWK = {
        kty: completeJwk.kty,
        crv: completeJwk.crv,
        x: completeJwk.x,
        y: completeJwk.y,
        kid,
        alg: 'ECDH-ES',
        use: 'enc',
      };
      this.entries.set(kid, { privateKey, publicJwk });
    }

    const configuredActiveKid = this.config.getOrThrow(
      'SECURE_CHANNEL_ACTIVE_KID',
    );
    if (!this.entries.has(configuredActiveKid)) {
      throw new Error('SECURE_CHANNEL_ACTIVE_KID does not match a private key');
    }
    this.activeKid = configuredActiveKid;
  }

  /**
   * 返回新 challenge 应引用的活动密钥标识。
   * Return the active key identifier that new challenges should reference.
   * @returns 已校验的活动 kid。/ The validated active kid.
   */
  getActiveKid(): string {
    return this.activeKid;
  }

  /**
   * 按 kid 获取当前或历史私钥，用于认证解密请求。
   * Look up a current or previous private key by kid to authenticate and decrypt a request.
   * @param kid 请求受保护头声明且已与 challenge 核对的密钥标识。/ Key identifier declared by the request header and checked against the challenge.
   * @returns 不可提取的 CryptoKey 私钥。/ The unextractable private CryptoKey.
   * @throws 密钥不在配置环中时抛出错误。/ Throws when the key is absent from the configured ring.
   */
  getPrivateKey(kid: string): CryptoKey {
    const entry = this.entries.get(kid);
    if (!entry) {
      throw new Error('Unknown secure channel key');
    }
    return entry.privateKey;
  }

  /**
   * 返回只含公共字段的 JWKS 副本，供客户端选择加密密钥。
   * Return a JWKS copy containing public fields only so clients can select an encryption key.
   * @returns 当前配置环的公共 JWK 集合。/ Public JWK set for the configured key ring.
   */
  getJwks(): JSONWebKeySet {
    return {
      keys: [...this.entries.values()].map(({ publicJwk }) => ({
        ...publicJwk,
      })),
    };
  }
}
