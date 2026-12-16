/*
 * 用途：验证 RedisService 的连接生命周期、启动失败关闭，以及把底层故障统一转换为 503 的行为。
 * Purpose: Verify RedisService connection lifecycle, fail-closed startup, and conversion of low-level failures into a uniform 503.
 * 运行位置：Vitest 单元测试进程，redis 客户端使用 mock。
 * Runtime: The Vitest unit-test process with a mocked Redis client.
 */
import { ServiceUnavailableException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { Environment } from '../config/environment.js';
import { RedisService } from './redis.service.js';

const { createClientMock } = vi.hoisted(() => ({ createClientMock: vi.fn() }));
vi.mock('redis', () => ({ createClient: createClientMock }));

const client = {
  isOpen: false,
  connect: vi.fn(),
  close: vi.fn(),
  on: vi.fn(),
};

const config = {
  getOrThrow: vi.fn((name: string) =>
    name === 'REDIS_URL' ? 'redis://127.0.0.1:6379' : undefined,
  ),
} as unknown as ConfigService<Environment, true>;

describe('RedisService', () => {
  let service: RedisService;

  // 每个用例都重新创建服务实例并重置 mock 状态，避免生命周期标记影响后续断言。
  // Recreate the service and reset mock state for every case so lifecycle flags do not leak into later assertions.
  beforeEach(() => {
    vi.clearAllMocks();
    client.isOpen = false;
    createClientMock.mockReturnValue(client);
    service = new RedisService(config);
  });

  it('creates a fail-closed client with bounded reconnect backoff', () => {
    expect(createClientMock).toHaveBeenCalledWith({
      url: 'redis://127.0.0.1:6379',
      disableOfflineQueue: true,
      socket: {
        connectTimeout: 1_000,
        reconnectStrategy: expect.any(Function),
      },
    });
    const options = createClientMock.mock.calls[0][0] as {
      socket: { reconnectStrategy: (retries: number) => number };
    };
    expect(options.socket.reconnectStrategy(0)).toBe(100);
    expect(options.socket.reconnectStrategy(5)).toBe(600);
    expect(options.socket.reconnectStrategy(100)).toBe(1_000);

    // 客户端必须监听 error 事件，避免连接中断时出现未处理的 EventEmitter 异常。
    // The client must listen for error events to avoid unhandled EventEmitter errors during disconnects.
    expect(client.on).toHaveBeenCalledWith('error', expect.any(Function));
    const onError = client.on.mock.calls[0][1] as () => void;
    expect(onError()).toBeUndefined();
    expect(service.getClient()).toBe(client);
  });

  it('returns the operation result from execute', async () => {
    await expect(service.execute(async () => 'value')).resolves.toBe('value');
  });

  it('converts low-level Redis failures into a generic 503 without leaking details', async () => {
    const error = await service
      .execute(async () => {
        throw new Error('secret internal redis address');
      })
      .catch((caught: unknown) => caught);

    expect(error).toBeInstanceOf(ServiceUnavailableException);
    const response = (error as ServiceUnavailableException).getResponse();
    expect(response).toEqual({
      code: 'SECURE_CHANNEL_UNAVAILABLE',
      message: 'Secure channel is temporarily unavailable',
    });
    expect(JSON.stringify(response)).not.toContain('secret internal');
  });

  it('connects during module init only when the client is closed', async () => {
    client.connect.mockResolvedValue(undefined);

    await service.onModuleInit();
    expect(client.connect).toHaveBeenCalledTimes(1);

    client.isOpen = true;
    await service.onModuleInit();
    expect(client.connect).toHaveBeenCalledTimes(1);
  });

  it('fails startup when the initial Redis connection fails', async () => {
    client.connect.mockRejectedValue(new Error('ECONNREFUSED 10.0.0.5'));

    await expect(service.onModuleInit()).rejects.toThrow(
      'Redis connection failed',
    );
  });

  it('closes the client during shutdown only when it is open', async () => {
    await service.onModuleDestroy();
    expect(client.close).not.toHaveBeenCalled();

    client.isOpen = true;
    client.close.mockResolvedValue(undefined);
    await service.onModuleDestroy();
    expect(client.close).toHaveBeenCalledTimes(1);
  });
});
