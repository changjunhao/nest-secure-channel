/*
 * 用途：装配安全通道的分档 Guard、签名验签、Redis nonce 防重放、JWE 解密、共享限流和示例业务控制器。
 * Purpose: Assemble the secure channel's tiered guard, signature verification, Redis nonce replay protection, JWE decryption, shared throttling, and example business controllers.
 * 运行位置：NestJS 服务端模块初始化和依赖注入阶段。
 * Runtime: NestJS server module initialization and dependency injection.
 */
import { Module } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { ThrottlerModule } from '@nestjs/throttler';
import { Environment } from '../config/environment.js';
import { BusinessExampleService } from '../examples/business-example.service.js';
import { ChannelExampleController } from '../examples/channel-example.controller.js';
import { RedisModule } from '../redis/redis.module.js';
import { RedisThrottlerStorage } from '../redis/redis-throttler.storage.js';
import { ChannelSecurityGuard } from './channel-security.guard.js';
import { JweCodecService } from './crypto/jwe-codec.service.js';
import { KeyProviderService } from './keys/key-provider.service.js';
import { NONCE_STORE } from './replay/nonce.store.js';
import { RedisNonceStore } from './replay/redis-nonce.store.js';
import { ReplayProtectionService } from './replay/replay-protection.service.js';
import { SecureChannelController } from './secure-channel.controller.js';
import { SecureTransportGuard } from './secure-transport.guard.js';
import { RequestSignatureService } from './signing/request-signature.service.js';
import { SigningKeyService } from './signing/signing-key.service.js';

/**
 * 安全通道功能模块。NestJS 根据这里的声明创建服务并解析它们之间的依赖。
 * Feature module for the secure channel. NestJS uses these declarations to create services and resolve their dependencies.
 */
@Module({
  imports: [
    RedisModule,
    ThrottlerModule.forRootAsync({
      imports: [ConfigModule, RedisModule],
      inject: [RedisThrottlerStorage, ConfigService],
      // 异步工厂在配置和 Redis Provider 就绪后创建 signed/sealed 两个命名限流桶；IPv6 按 /64 子网聚合客户端。
      // The async factory creates two named throttlers, signed and sealed, after configuration and Redis providers are ready; IPv6 clients are grouped by /64 subnet.
      useFactory: (
        storage: RedisThrottlerStorage,
        config: ConfigService<Environment, true>,
      ) => {
        const ttl = config.getOrThrow('RATE_LIMIT_WINDOW_MS');
        return {
          storage,
          ipv6SubnetPrefix: 64,
          throttlers: [
            {
              name: 'signed',
              ttl,
              limit: config.getOrThrow('SIGNED_LIMIT'),
              blockDuration: ttl,
            },
            {
              name: 'sealed',
              ttl,
              limit: config.getOrThrow('SEALED_LIMIT'),
              blockDuration: ttl,
            },
          ],
        };
      },
    }),
  ],
  controllers: [SecureChannelController, ChannelExampleController],
  providers: [
    BusinessExampleService,
    KeyProviderService,
    JweCodecService,
    SigningKeyService,
    RequestSignatureService,
    RedisNonceStore,
    // useExisting 让接口 token 与具体类指向同一个实例，避免创建两份 RedisNonceStore。
    // useExisting binds the interface token and concrete class to the same instance instead of creating two RedisNonceStore objects.
    { provide: NONCE_STORE, useExisting: RedisNonceStore },
    ReplayProtectionService,
    ChannelSecurityGuard,
    SecureTransportGuard,
  ],
  exports: [
    ChannelSecurityGuard,
    RequestSignatureService,
    ReplayProtectionService,
    SigningKeyService,
  ],
})
export class SecureChannelModule {}
