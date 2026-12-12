/*
 * 用途：声明根模块，把配置、Redis、安全通道和示例控制器组装成一个 NestJS 应用。
 * Purpose: Declare the root module that assembles configuration, Redis, the secure channel, and the sample controller.
 * 运行位置：NestJS 服务端进程，由 src/main.ts 中的 NestFactory 加载。
 * Runtime: The NestJS server process, loaded by NestFactory in src/main.ts.
 */
import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { AppController } from './app.controller.js';
import { AppService } from './app.service.js';
import { environmentSchema } from './config/environment.js';
import { RedisModule } from './redis/redis.module.js';
import { SecureChannelModule } from './secure-channel/secure-channel.module.js';

/**
 * 根模块是依赖注入容器的装配入口：imports 引入其他模块，controllers 接收请求，providers 保存可注入服务。
 * The root module assembles the dependency-injection container: imports bring in modules, controllers receive requests, and providers hold injectable services.
 */
@Module({
  imports: [
    ConfigModule.forRoot({
      isGlobal: true,
      cache: true,
      validationSchema: environmentSchema,
    }),
    RedisModule,
    SecureChannelModule,
  ],
  controllers: [AppController],
  providers: [AppService],
})
export class AppModule {}
