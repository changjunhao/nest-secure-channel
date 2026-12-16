/*
 * 用途：暴露公开发现端点，返回服务端加密公钥、活动 kid、接受的签名 kid、audience 和签名版本。
 * Purpose: Expose the public discovery endpoint returning server encryption keys, active kid, accepted signing kids, audience, and signature version.
 * 运行位置：NestJS 服务端请求生命周期：body parser → Guard → Schema 校验 → Controller。
 * Runtime: NestJS request lifecycle: body parser → guards → schema validation → controller.
 */
import { Controller, Get, Header, UseFilters } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Environment } from '../config/environment.js';
import { KeyProviderService } from './keys/key-provider.service.js';
import { PublicChannel } from './policy/channel-tier.decorator.js';
import { SIGNATURE_VERSION } from './signing/signature.js';
import { SigningKeyService } from './signing/signing-key.service.js';
import { SecureChannelFilter } from './secure-channel.filter.js';
import type { ChannelDiscovery } from './secure-channel.types.js';

/**
 * 路由入口。`@UseFilters` 转换端点异常，`@PublicChannel` 声明无需签名的公开发现端点。
 * Route entry point. `@UseFilters` transforms endpoint exceptions and `@PublicChannel` declares the unsigned public discovery endpoint.
 */
@Controller('/v1/secure-channel')
@UseFilters(SecureChannelFilter)
export class SecureChannelController {
  /**
   * @param keys 提供公共 JWKS 和活动加密 kid 的密钥服务。/ Key service supplying public JWKS and the active encryption kid.
   * @param signingKeys 提供接受的签名 kid 列表的密钥环。/ Key ring supplying accepted signing kids.
   * @param config 提供 audience 等配置。/ Configuration supplying values such as audience.
   */
  constructor(
    private readonly keys: KeyProviderService,
    private readonly signingKeys: SigningKeyService,
    private readonly config: ConfigService<Environment, true>,
  ) {}

  /**
   * 返回公共发现文档；公钥可短暂缓存，私钥字段和签名密钥永不发布。
   * Return the public discovery document; public keys may be cached briefly, while private key fields and signing secrets are never published.
   * @returns 当前及历史服务端公钥、活动加密 kid、签名 kid、audience 和签名版本。/ Public server keys, active encryption kid, signing kids, audience, and signature version.
   */
  @Get('keys')
  @PublicChannel()
  @Header('Cache-Control', 'public, max-age=60')
  getKeys(): ChannelDiscovery {
    return {
      keys: this.keys.getJwks().keys,
      activeKid: this.keys.getActiveKid(),
      signingKids: this.signingKeys.getAcceptedKids(),
      audience: this.config.getOrThrow('SECURE_CHANNEL_AUDIENCE'),
      signatureVersion: SIGNATURE_VERSION,
    };
  }
}
