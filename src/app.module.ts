import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { AppController } from './app.controller.js';
import { AppService } from './app.service.js';
import { environmentSchema } from './config/environment.js';
import { RedisModule } from './redis/redis.module.js';
import { SecureChannelModule } from './secure-channel/secure-channel.module.js';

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
