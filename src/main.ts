/*
 * 用途：启动 NestJS 服务端，配置 HTTP 适配器、安全中间件和进程监听。
 * Purpose: Start the NestJS server and configure its HTTP adapter, security middleware, and listener.
 * 运行位置：服务端 Node.js 进程；这是执行 `pnpm start` 时进入的应用入口。
 * Runtime: The server-side Node.js process; this is the application entry point used by `pnpm start`.
 */
import { NestFactory } from '@nestjs/core';
import { ConfigModule } from '@nestjs/config';
import { NestNodeApplication, NodeAdapter } from '@nestjs/platform-node';
import helmet from 'helmet';
import { AppModule } from './app.module.js';

/**
 * 创建并启动应用。NestFactory 根据根模块组装依赖，NodeAdapter 则负责实际处理 HTTP 请求。
 * Create and start the application. NestFactory assembles dependencies from the root module, while NodeAdapter handles HTTP requests.
 * @returns 应用开始监听端口后完成的 Promise。/ A Promise that resolves after the application starts listening.
 */
async function bootstrap() {
  // 先等待环境变量加载，避免后续配置读取到尚未初始化的值。
  // Wait for environment variables before any later code reads configuration.
  await ConfigModule.envVariablesLoaded;
  // 只信任显式列出的代理地址或子网，使 req.secure 和客户端 IP 能反映代理后的真实请求。
  // Trust only explicitly listed proxy addresses or subnets so req.secure and client IPs reflect requests behind those proxies.
  const trustProxy = process.env.TRUST_PROXY?.split(',')
    .map((value) => value.trim())
    .filter(Boolean);
  // rawBody: true 让 NodeAdapter 保留原始 JSON 字节到 req.rawBody，签名校验必须基于发送的原始字节。
  // rawBody: true keeps the original JSON bytes on req.rawBody; signature verification must cover the exact bytes sent.
  const app = await NestFactory.create<NestNodeApplication>(
    AppModule,
    new NodeAdapter({ trustProxy }),
    { rawBody: true },
  );
  // 限制 JSON 请求体大小，防止过大的输入在进入控制器前消耗过多内存。
  // Limit JSON bodies before they reach controllers to reduce memory pressure from oversized input.
  app.useBodyParser('json', {
    limit: process.env.SECURE_CHANNEL_BODY_LIMIT ?? '64kb',
  });
  // Helmet 设置常用安全响应头；HSTS 只在生产环境启用。关闭钩子让 Redis 等资源能正常释放。
  // Helmet sets common security headers; HSTS is production-only. Shutdown hooks let resources such as Redis close cleanly.
  app.use(helmet({ hsts: process.env.NODE_ENV === 'production' }));
  app.enableShutdownHooks();
  await app.listen(process.env.PORT ?? 3000);
}
await bootstrap();
