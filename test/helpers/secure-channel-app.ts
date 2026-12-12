/*
 * 用途：用测试环境变量和隔离 Redis 创建真实 NestJS 应用，并监听随机回环端口。
 * Purpose: Create a real NestJS application with test environment values and isolated Redis, listening on a random loopback port.
 * 运行位置：Vitest e2e 测试进程；这里的装配方式不是生产启动模板。
 * Runtime: The Vitest e2e process; this assembly is not a production startup template.
 */
import { AddressInfo } from 'node:net';
import { ConfigService } from '@nestjs/config';
import { Test } from '@nestjs/testing';
import { NestNodeApplication, NodeAdapter } from '@nestjs/platform-node';
import { environmentSchema } from '../../src/config/environment.js';
import { TestKey } from './secure-channel-test-keys.js';

/** 测试应用所需的共享 Redis、测试密钥和可选环境覆盖。/ Shared Redis, test key, and optional environment overrides for a test application. */
export interface TestAppOptions {
  redisUrl: string;
  key: TestKey;
  env?: Record<string, string>;
}

/**
 * 创建独立 Nest 应用容器。先写环境再动态 import，确保模块初始化读取测试配置；ConfigService 覆盖保证使用同一份已校验值。
 * Create an independent Nest application container. Environment is assigned before dynamic import so module initialization reads test configuration; the ConfigService override ensures the same validated values are used.
 * 显式传入 NodeAdapter 与生产入口一致，避免 NestJS 回退到未安装的默认 Express 适配器。/ Passing NodeAdapter explicitly matches the production entry and prevents NestJS from falling back to the uninstalled default Express adapter.
 * @param options Redis 地址、测试私钥及环境覆盖。/ Redis URL, test private key, and environment overrides.
 * @returns 可关闭的应用和实际随机端口 URL；调用方负责关闭 app。/ Closeable application and actual random-port URL; the caller owns app shutdown.
 */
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
  // 非默认 HTTP 适配器必须显式传入测试应用，不能只依赖 main.ts 的配置。
  // A non-default HTTP adapter must also be passed explicitly to test applications; main.ts configuration alone is insufficient.
  const app = moduleFixture.createNestApplication<NestNodeApplication>(
    new NodeAdapter(),
  );
  app.useBodyParser('json', { limit: '64kb' });
  await app.init();
  // 端口 0 由操作系统选择空闲端口，避免并行或重复测试争用固定端口。
  // Port 0 lets the operating system choose a free port, avoiding fixed-port conflicts across repeated or parallel tests.
  await app.listen(0, '127.0.0.1');
  const address = app.getHttpServer().address() as AddressInfo;

  return { app, url: `http://127.0.0.1:${address.port}` };
}
