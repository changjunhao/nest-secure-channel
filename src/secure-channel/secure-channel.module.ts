/*
 * 用途：装配安全通道的控制器、密码学服务、challenge 存储、HTTPS Guard 和 Redis 共享限流。
 * Purpose: Assemble the secure channel's controller, cryptographic services, challenge store, HTTPS guard, and Redis-backed shared throttling.
 * 运行位置：NestJS 服务端模块初始化和依赖注入阶段。
 * Runtime: NestJS server module initialization and dependency injection.
 */
import { Module } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { ThrottlerModule } from '@nestjs/throttler';
import { Environment } from '../config/environment.js';
import { BusinessExampleService } from '../examples/business-example.service.js';
import { RedisModule } from '../redis/redis.module.js';
import { RedisThrottlerStorage } from '../redis/redis-throttler.storage.js';
import { ChallengeService } from './challenge/challenge.service.js';
import { CHALLENGE_STORE } from './challenge/challenge.store.js';
import { RedisChallengeStore } from './challenge/redis-challenge.store.js';
import { JweCodecService } from './crypto/jwe-codec.service.js';
import { KeyProviderService } from './keys/key-provider.service.js';
import { SecureChannelController } from './secure-channel.controller.js';
import { SecureChannelService } from './secure-channel.service.js';
import { SecureTransportGuard } from './secure-transport.guard.js';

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
      // 异步工厂在配置和 Redis Provider 就绪后创建两个命名限流桶；IPv6 按 /64 子网聚合客户端。
      // The async factory creates two named throttlers after configuration and Redis providers are ready; IPv6 clients are grouped by /64 subnet.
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
              name: 'challenge',
              ttl,
              limit: config.getOrThrow('CHALLENGE_LIMIT'),
              blockDuration: ttl,
            },
            {
              name: 'messages',
              ttl,
              limit: config.getOrThrow('MESSAGE_LIMIT'),
              blockDuration: ttl,
            },
          ],
        };
      },
    }),
  ],
  controllers: [SecureChannelController],
  providers: [
    BusinessExampleService,
    KeyProviderService,
    JweCodecService,
    ChallengeService,
    RedisChallengeStore,
    // useExisting 让接口 token 与具体类指向同一个实例，避免创建两份 RedisChallengeStore。
    // useExisting binds the interface token and concrete class to the same instance instead of creating two RedisChallengeStore objects.
    { provide: CHALLENGE_STORE, useExisting: RedisChallengeStore },
    SecureChannelService,
    SecureTransportGuard,
  ],
})
export class SecureChannelModule {}
