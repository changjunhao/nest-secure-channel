/*
 * 用途：用 Zod 在启动时校验环境变量，并把字符串输入转换为应用需要的类型和默认值。
 * Purpose: Validate environment variables at startup with Zod and convert string input into the types and defaults used by the application.
 * 运行位置：NestJS 服务端启动及测试配置阶段。
 * Runtime: NestJS server startup and test configuration.
 */
import { z } from 'zod';

/**
 * 把空字符串视为“未配置”，同时保留其他输入供 Zod 继续校验。
 * Treat an empty string as "not configured" while preserving other input for Zod validation.
 * @param value 从环境变量读取的原始值。/ The raw value read from an environment variable.
 * @returns 空字符串对应 undefined，否则返回原值。/ Undefined for an empty string; otherwise the original value.
 */
const optionalString = (value: unknown) => (value === '' ? undefined : value);

/**
 * 环境变量的运行时契约。环境变量通常是字符串，z.coerce 会先转换数字，再检查整数和范围。
 * Runtime contract for environment variables. Since environment values are usually strings, z.coerce converts numbers before checking integer and range constraints.
 * 校验失败会阻止应用使用不完整或不安全的配置启动。
 * Validation failure prevents the application from starting with incomplete or unsafe configuration.
 */
export const environmentSchema = z.object({
  NODE_ENV: z
    .enum(['development', 'test', 'production'])
    .default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  REDIS_URL: z.url().default('redis://127.0.0.1:6379'),
  SECURE_CHANNEL_PRIVATE_KEYS_JSON: z.string().min(2),
  SECURE_CHANNEL_ACTIVE_KID: z.string().min(1),
  SECURE_CHANNEL_SIGNING_KEYS_JSON: z.string().min(2),
  SECURE_CHANNEL_AUDIENCE: z.string().min(1).default('nest-secure-channel'),
  SECURE_CHANNEL_TIMESTAMP_TOLERANCE_MS: z.coerce
    .number()
    .int()
    .min(5_000)
    .max(120_000)
    .default(60_000),
  SECURE_CHANNEL_MAX_PLAINTEXT_BYTES: z.coerce
    .number()
    .int()
    .min(1_024)
    .max(16_384)
    .default(16_384),
  SECURE_CHANNEL_BODY_LIMIT: z
    .string()
    .regex(/^\d+(?:kb|mb)$/)
    .default('64kb'),
  SIGNED_LIMIT: z.coerce.number().int().min(1).default(60),
  SEALED_LIMIT: z.coerce.number().int().min(1).default(20),
  RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1_000).default(60_000),
  // 只接受代理地址或子网；数字跳数容易因部署拓扑误判而信任错误客户端。
  // Accept proxy addresses or subnets only; numeric hop counts can trust the wrong client when deployment topology differs.
  TRUST_PROXY: z.preprocess(
    optionalString,
    z
      .string()
      .min(1)
      .refine((value) => !/^\d+$/.test(value), {
        message: 'Use proxy addresses or subnets, not a hop count',
      })
      .optional(),
  ),
});

/**
 * 从运行时 Schema 推导出的配置类型，使 TypeScript 类型与 Zod 校验规则保持同一来源。
 * Configuration type inferred from the runtime schema, keeping TypeScript types and Zod rules at a single source of truth.
 */
export type Environment = z.infer<typeof environmentSchema>;
