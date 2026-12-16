/*
 * 用途：定义登录和创建订单两个演示业务的严格请求、响应 Schema。
 * Purpose: Define strict request and response schemas for the login and create-order business examples.
 * 运行位置：NestJS 服务端认证解密后，以及 Node.js 客户端解析加密响应时。
 * Runtime: After authenticated decryption on the NestJS server and when the Node.js client parses encrypted responses.
 */
import { z } from 'zod';

/** 登录请求直接承载原始演示凭据，由外层 JWE 与 HTTPS 共同保护。/ Login requests carry raw demo credentials protected by both JWE and HTTPS. */
export const loginRequestSchema = z
  .object({
    action: z.literal('login'),
    email: z.email().max(254),
    password: z.string().min(1).max(128),
  })
  .strict();

/** 登录成功响应只返回短期演示令牌，不包含密码。/ Successful login responses contain a short-lived demo token and never the password. */
export const loginResponseSchema = z
  .object({
    action: z.literal('login'),
    accessToken: z.base64url().length(43),
    tokenType: z.literal('Bearer'),
    expiresIn: z.number().int().positive(),
  })
  .strict();

/** 创建订单使用独立幂等键，金额以最小货币单位表示，避免浮点误差；访问令牌由 Authorization 头承载，不在明文请求体中传输。/ Order creation uses a separate idempotency key and minor currency units to avoid floating-point errors; the access token travels in the Authorization header rather than the plaintext body. */
export const createOrderRequestSchema = z
  .object({
    action: z.literal('create-order'),
    idempotencyKey: z.uuid(),
    amount: z.number().int().positive().max(100_000_000),
    currency: z.enum(['CNY', 'USD']),
  })
  .strict();

/** 相同幂等键和相同订单内容返回原订单，并以 idempotentReplay 标识命中幂等记录。/ Repeating the same key and order returns the original order with idempotentReplay set. */
export const createOrderResponseSchema = z
  .object({
    action: z.literal('create-order'),
    orderId: z.uuid(),
    amount: z.number().int().positive(),
    currency: z.enum(['CNY', 'USD']),
    status: z.literal('created'),
    createdAt: z.iso.datetime(),
    idempotentReplay: z.boolean(),
  })
  .strict();

/** 通过 action 区分两种业务明文，未知字段和未知业务都会被拒绝。/ Discriminate business plaintext by action so unknown fields and operations are rejected. */
export const businessPayloadSchema = z.discriminatedUnion('action', [
  loginRequestSchema,
  createOrderRequestSchema,
]);

export type LoginRequest = z.infer<typeof loginRequestSchema>;
export type LoginResponse = z.infer<typeof loginResponseSchema>;
export type CreateOrderRequest = z.infer<typeof createOrderRequestSchema>;
export type CreateOrderResponse = z.infer<typeof createOrderResponseSchema>;
export type BusinessPayload = z.infer<typeof businessPayloadSchema>;
export type BusinessResponse = LoginResponse | CreateOrderResponse;
