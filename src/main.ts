import { NestFactory } from '@nestjs/core';
import { ConfigModule } from '@nestjs/config';
import { NestNodeApplication, NodeAdapter } from '@nestjs/platform-node';
import helmet from 'helmet';
import { AppModule } from './app.module.js';

async function bootstrap() {
  await ConfigModule.envVariablesLoaded;
  const trustProxy = process.env.TRUST_PROXY?.split(',')
    .map((value) => value.trim())
    .filter(Boolean);
  const app = await NestFactory.create<NestNodeApplication>(
    AppModule,
    new NodeAdapter({ trustProxy }),
  );
  app.useBodyParser('json', {
    limit: process.env.SECURE_CHANNEL_BODY_LIMIT ?? '64kb',
  });
  app.use(helmet({ hsts: process.env.NODE_ENV === 'production' }));
  app.enableShutdownHooks();
  await app.listen(process.env.PORT ?? 3000);
}
await bootstrap();
