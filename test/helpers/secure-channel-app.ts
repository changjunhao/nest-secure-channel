import { AddressInfo } from 'node:net';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { NestNodeApplication, NodeAdapter } from '@nestjs/platform-node';
import { environmentSchema } from '../../src/config/environment.js';
import { TestKey } from './secure-channel-test-keys.js';

export interface TestAppOptions {
  redisUrl: string;
  key: TestKey;
  env?: Record<string, string>;
}

export async function startTestApp(options: TestAppOptions) {
  Object.assign(process.env, {
    NODE_ENV: 'test',
    REDIS_URL: options.redisUrl,
    SECURE_CHANNEL_PRIVATE_KEYS_JSON: JSON.stringify([options.key.jwk]),
    SECURE_CHANNEL_ACTIVE_KID: options.key.kid,
    SECURE_CHANNEL_AUDIENCE: 'nest-secure-channel',
    SECURE_CHANNEL_CHALLENGE_TTL_MS: '60000',
    SECURE_CHANNEL_MAX_PLAINTEXT_BYTES: '16384',
    SECURE_CHANNEL_BODY_LIMIT: '64kb',
    CHALLENGE_LIMIT: '1000',
    MESSAGE_LIMIT: '1000',
    RATE_LIMIT_WINDOW_MS: '60000',
    TRUST_PROXY: '',
    ...options.env,
  });
  const { AppModule } = await import('../../src/app.module.js');
  const config = new ConfigService(environmentSchema.parse(process.env));
  const moduleFixture = await Test.createTestingModule({
    imports: [AppModule],
  })
    .overrideProvider(ConfigService)
    .useValue(config)
    .compile();
  const app = moduleFixture.createNestApplication<NestNodeApplication>(
    new NodeAdapter(),
  );
  app.useBodyParser('json', { limit: '64kb' });
  await app.init();
  await app.listen(0, '127.0.0.1');
  const address = app.getHttpServer().address() as AddressInfo;

  return { app, url: `http://127.0.0.1:${address.port}` };
}
