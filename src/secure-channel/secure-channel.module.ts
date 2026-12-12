import { Module } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { ThrottlerModule } from '@nestjs/throttler';
import { Environment } from '../config/environment.js';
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

@Module({
  imports: [
    RedisModule,
    ThrottlerModule.forRootAsync({
      imports: [ConfigModule, RedisModule],
      inject: [RedisThrottlerStorage, ConfigService],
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
    KeyProviderService,
    JweCodecService,
    ChallengeService,
    RedisChallengeStore,
    { provide: CHALLENGE_STORE, useExisting: RedisChallengeStore },
    SecureChannelService,
    SecureTransportGuard,
  ],
})
export class SecureChannelModule {}
