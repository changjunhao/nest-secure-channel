/*
 * 用途：为 e2e 测试选择并管理隔离 Redis，可使用外部测试地址、Testcontainers 或本地 redis-server。
 * Purpose: Select and manage isolated Redis for e2e tests using an external test URL, Testcontainers, or a local redis-server.
 * 运行位置：Vitest e2e 测试进程；flushDb 会清空所选数据库，绝不能指向开发或生产 Redis。
 * Runtime: The Vitest e2e process; flushDb erases the selected database, which must never be a development or production Redis.
 */
import { spawn, ChildProcess } from 'node:child_process';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import { createServer } from 'node:net';
import { homedir } from 'node:os';
import { join } from 'node:path';
import { RedisContainer } from '@testcontainers/redis';
import { createClient } from 'redis';

/**
 * 测试 Redis 连接地址及清理函数。stop 只负责释放本辅助模块创建的资源，外部 E2E_REDIS_URL 对应空操作。
 * Test Redis URL and cleanup function. stop releases resources created by this helper and is a no-op for an external E2E_REDIS_URL.
 */
export interface TestRedis {
  url: string;
  stop: () => Promise<void>;
}

/**
 * 按优先级选择 Redis：显式 E2E_REDIS_URL → 可用 Docker socket 上的临时容器 → 本地临时 redis-server。
 * Select Redis in priority order: explicit E2E_REDIS_URL → disposable container through an available Docker socket → temporary local redis-server.
 * @returns 隔离测试地址及清理所需的资源句柄。/ Isolated test URL and resource handle needed for cleanup.
 */
export async function startTestRedis(): Promise<TestRedis> {
  if (process.env.E2E_REDIS_URL) {
    return { url: process.env.E2E_REDIS_URL, stop: async () => undefined };
  }

  const dockerSocket =
    process.platform === 'win32'
      ? false
      : existsSync('/var/run/docker.sock') ||
        existsSync(join(homedir(), '.docker/run/docker.sock'));
  if (dockerSocket) {
    const container = await new RedisContainer('redis:8-alpine').start();
    return {
      url: container.getConnectionUrl(),
      stop: async () => {
        await container.stop();
      },
    };
  }

  return startLocalRedis();
}

/**
 * 清空测试数据库，使用例之间不共享 challenge 或限流计数。
 * Clear the test database so challenges and throttling counters do not leak between cases.
 * 警告：这是破坏性操作，url 只能指向专用隔离测试数据库。/ Warning: this is destructive; url must identify a dedicated isolated test database only.
 * @param url 隔离测试 Redis 地址。/ URL of the isolated test Redis.
 * @returns 清空并关闭临时客户端后解决的 Promise。/ A Promise that resolves after flushing and closing the temporary client.
 */
export async function flushTestRedis(url: string): Promise<void> {
  const client = createClient({ url });
  await client.connect();
  try {
    await client.flushDb();
  } finally {
    await client.close();
  }
}

/**
 * 在没有外部地址和 Docker 时启动无持久化的回环 Redis 子进程。
 * Start a non-persistent loopback Redis child process when neither an external URL nor Docker is available.
 * @returns 随机端口地址及停止子进程的清理函数。/ Random-port URL and cleanup function that stops the child process.
 */
async function startLocalRedis(): Promise<TestRedis> {
  const port = await availablePort();
  const child = spawn(
    'redis-server',
    [
      '--bind',
      '127.0.0.1',
      '--port',
      String(port),
      '--save',
      '',
      '--appendonly',
      'no',
    ],
    { stdio: ['ignore', 'pipe', 'pipe'] },
  );
  await waitUntilReady(child);

  return {
    url: `redis://127.0.0.1:${port}`,
    stop: async () => {
      if (child.exitCode === null && child.signalCode === null) {
        const exited = once(child, 'exit');
        child.kill('SIGTERM');
        await exited;
      }
    },
  };
}

/**
 * 让操作系统分配临时空闲端口，然后释放监听供 Redis 使用。
 * Ask the operating system for a temporary free port, then release the listener for Redis to use.
 * @returns 可用于本地 Redis 的 TCP 端口。/ TCP port available for local Redis.
 * @throws 无法取得端口或关闭临时监听失败时抛出错误。/ Throws when no port can be obtained or the temporary listener cannot close.
 */
async function availablePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (!address || typeof address === 'string') {
    throw new Error('Unable to allocate a Redis test port');
  }
  const { port } = address;
  await new Promise<void>((resolve, reject) =>
    server.close((error) => (error ? reject(error) : resolve())),
  );
  return port;
}

/**
 * 等待 Redis 输出就绪标志；启动超时、进程错误或提前退出都会拒绝测试启动。
 * Wait for Redis to print its readiness marker; startup timeout, process errors, and early exit reject test startup.
 * @param child 已启动的 redis-server 子进程。/ Started redis-server child process.
 * @returns 服务可接受连接后解决的 Promise。/ A Promise that resolves once the server accepts connections.
 */
async function waitUntilReady(child: ChildProcess): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const timeout = setTimeout(() => {
      child.kill('SIGTERM');
      reject(new Error('Redis test server startup timed out'));
    }, 5_000);
    child.stdout?.on('data', (chunk: Buffer) => {
      if (chunk.toString().includes('Ready to accept connections')) {
        clearTimeout(timeout);
        resolve();
      }
    });
    child.once('error', (error) => {
      clearTimeout(timeout);
      reject(error);
    });
    child.once('exit', (code) => {
      clearTimeout(timeout);
      reject(new Error(`Redis test server exited with code ${code}`));
    });
  });
}
