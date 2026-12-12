/*
 * 用途：配置真实 NestJS 应用和隔离 Redis 的 e2e 测试发现、串行执行及长超时。
 * Purpose: Configure e2e discovery, serial execution, and extended timeouts for real NestJS applications and isolated Redis.
 * 运行位置：Vitest 配置加载阶段，由 `pnpm run test:e2e` 显式选择。
 * Runtime: Vitest configuration loading, selected explicitly by `pnpm run test:e2e`.
 */
import { defineConfig } from 'vitest/config';

export default defineConfig({
  resolve: { tsconfigPaths: true },
  test: {
    // 只匹配 e2e 文件；globals 和 root 与单元测试配置保持一致。
    // Match only e2e files; globals and root remain consistent with the unit-test configuration.
    globals: true,
    root: './',
    include: ['**/*.e2e-spec.ts'],
    // 测试会修改共享 process.env 和 Redis 状态，因此文件串行执行；长超时留给容器及真实网络资源启动和清理。
    // Tests mutate shared process.env and Redis state, so files run serially; extended timeouts allow container and real-network startup and cleanup.
    fileParallelism: false,
    testTimeout: 120_000,
    hookTimeout: 120_000,
  },
});
