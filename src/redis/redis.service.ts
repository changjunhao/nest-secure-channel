/*
 * 用途：管理全应用共享的 Redis 连接、生命周期和统一存储错误。
 * Purpose: Manage the application-wide Redis connection, its lifecycle, and uniform storage errors.
 * 运行位置：NestJS 服务端进程；challenge 和限流存储通过此服务访问 Redis。
 * Runtime: The NestJS server process; challenge and throttler stores access Redis through this service.
 */
import {
  Injectable,
  OnModuleDestroy,
  OnModuleInit,
  ServiceUnavailableException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createClient, RedisClientType } from 'redis';
import { Environment } from '../config/environment.js';

/**
 * 复用一个 Redis 客户端，并在连接不可用时失败关闭（fail-closed），不会退回到进程内存而破坏多实例共享状态。
 * Reuse one Redis client and fail closed when it is unavailable; never fall back to process memory, which would break state sharing across instances.
 */
@Injectable()
export class RedisService implements OnModuleInit, OnModuleDestroy {
  private readonly client: RedisClientType;

  /**
   * 创建客户端但暂不连接；实际连接由 onModuleInit 生命周期钩子完成。
   * Create the client without connecting yet; the onModuleInit lifecycle hook establishes the connection.
   * disableOfflineQueue 避免离线期间堆积请求，重连策略限制退避时间。/ disableOfflineQueue prevents queued requests while offline, and the reconnect strategy bounds backoff.
   * @param config 提供 REDIS_URL 的配置服务。/ Configuration service supplying REDIS_URL.
   */
  constructor(config: ConfigService<Environment, true>) {
    this.client = createClient({
      url: config.getOrThrow('REDIS_URL'),
      disableOfflineQueue: true,
      socket: {
        connectTimeout: 1_000,
        reconnectStrategy: (retries) => Math.min(1_000, (retries + 1) * 100),
      },
    });
    this.client.on('error', () => undefined);
  }

  /**
   * 暴露底层客户端给 Redis 存储实现，普通业务代码应优先使用 execute 包装操作。
   * Expose the underlying client to Redis storage implementations; ordinary business code should prefer execute to wrap operations.
   * @returns 本服务持有的共享 Redis 客户端。/ The shared Redis client owned by this service.
   */
  getClient(): RedisClientType {
    return this.client;
  }

  /**
   * 执行 Redis 操作并把底层失败统一转换为不泄露细节的 503，调用方不会把存储故障误当成无效 challenge。
   * Execute a Redis operation and convert low-level failures into a generic 503, preventing callers from treating storage failure as an invalid challenge.
   * @param operation 使用共享客户端执行的异步操作。/ Asynchronous operation performed with the shared client.
   * @returns 操作原始结果。/ The operation's original result.
   * @throws Redis 操作失败时抛出 ServiceUnavailableException。/ Throws ServiceUnavailableException when the Redis operation fails.
   */
  async execute<T>(operation: () => Promise<T>): Promise<T> {
    try {
      return await operation();
    } catch {
      throw new ServiceUnavailableException({
        code: 'SECURE_CHANNEL_UNAVAILABLE',
        message: 'Secure channel is temporarily unavailable',
      });
    }
  }

  /**
   * 在模块初始化时建立连接；连接失败会阻止应用以缺少共享状态的方式启动。
   * Connect during module initialization; connection failure prevents the application from starting without shared state.
   * @returns 连接完成后解决的 Promise。/ A Promise that resolves after connection.
   * @throws 初始 Redis 连接失败时抛出错误。/ Throws when the initial Redis connection fails.
   */
  async onModuleInit(): Promise<void> {
    if (!this.client.isOpen) {
      try {
        await this.client.connect();
      } catch {
        throw new Error('Redis connection failed');
      }
    }
  }

  /**
   * 在 NestJS 关闭钩子触发时释放连接，避免遗留套接字。
   * Release the connection when NestJS shutdown hooks run, avoiding leaked sockets.
   * @returns 客户端关闭后解决的 Promise。/ A Promise that resolves after the client closes.
   */
  async onModuleDestroy(): Promise<void> {
    if (this.client.isOpen) {
      await this.client.close();
    }
  }
}
