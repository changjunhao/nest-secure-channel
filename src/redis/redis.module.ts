/*
 * 用途：把 Redis 连接服务和共享限流存储注册为全应用可注入的 Provider。
 * Purpose: Register the Redis connection service and shared throttler storage as providers injectable throughout the application.
 * 运行位置：NestJS 服务端模块装配阶段。
 * Runtime: NestJS server module assembly.
 */
import { Global, Module } from '@nestjs/common';
import { RedisService } from './redis.service.js';
import { RedisThrottlerStorage } from './redis-throttler.storage.js';

/**
 * `@Global()` 让其他模块不必重复导入本模块即可使用导出的 Redis 服务；根模块仍只导入一次。
 * `@Global()` lets other modules use the exported Redis services without repeatedly importing this module; the root module still imports it once.
 */
@Global()
@Module({
  providers: [RedisService, RedisThrottlerStorage],
  exports: [RedisService, RedisThrottlerStorage],
})
export class RedisModule {}
