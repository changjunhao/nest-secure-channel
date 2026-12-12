/*
 * 用途：配置单元测试发现规则、全局测试 API 和 tsconfig 路径别名解析。
 * Purpose: Configure unit-test discovery, global test APIs, and tsconfig path-alias resolution.
 * 运行位置：Vitest 配置加载阶段；`pnpm test` 默认使用此文件，递归匹配 `.spec.ts` 文件。
 * Runtime: Vitest configuration loading; `pnpm test` uses this file by default and recursively matches `.spec.ts` files.
 */
import { defineConfig } from 'vitest/config';

export default defineConfig({
  // 解析 tsconfig.json 中声明的路径别名，包括 `nest g library` 新增的别名；此选项由 Vite 8 提供。
  // Resolve path aliases declared in tsconfig.json, including those added by `nest g library`; Vite 8 provides this option.
  resolve: { tsconfigPaths: true },
  test: {
    // globals 允许测试直接使用 describe/it 等 API；root 固定为项目根目录。
    // globals lets tests use APIs such as describe/it directly; root is fixed at the project root.
    globals: true,
    root: './',
    include: ['**/*.spec.ts'],
  },
});
