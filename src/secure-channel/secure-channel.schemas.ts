/*
 * 用途：用 Zod 校验安全通道的运行时数据，包括 challenge、公钥、JWE 和外层请求信封。
 * Purpose: Validate runtime secure-channel data with Zod, including challenges, public keys, JWE objects, and outer request envelopes.
 * 运行位置：NestJS 服务端、Node.js 参考客户端和 Vitest 测试进程。
 * Runtime: The NestJS server, Node.js reference client, and Vitest test processes.
 * 阅读导航：对应 TypeScript 契约见 secure-channel.types.ts。
 * Reading path: See secure-channel.types.ts for the related TypeScript contracts.
 */
import { z } from 'zod';
import { businessPayloadSchema } from '../examples/business-example.schemas.js';
import {
  SECURE_CHANNEL_MESSAGE_METHOD,
  SECURE_CHANNEL_MESSAGE_PATH,
} from './secure-channel.types.js';

/** 32 字节随机值经 Base64URL 编码后为 43 个字符。/ A 32-byte random value has 43 characters after Base64URL encoding. */
export const nonceSchema = z.base64url().length(43);

/** 校验 Redis 中保存的 challenge；.strict() 会拒绝未声明字段。/ Validate a stored Redis challenge; .strict() rejects undeclared fields. */
export const challengeRecordSchema = z
  .object({
    kid: z.string().min(1),
    audience: z.string().min(1),
    method: z.literal(SECURE_CHANNEL_MESSAGE_METHOD),
    path: z.literal(SECURE_CHANNEL_MESSAGE_PATH),
    issuedAt: z.number().int().nonnegative(),
    expiresAt: z.number().int().positive(),
  })
  .strict();

/** 限制解密后的消息结构和字符数，字节上限另由 JWE 编解码服务检查。/ Limit decrypted message structure and characters; the JWE codec separately enforces the byte limit. */
export const messagePayloadSchema = z
  .object({ message: z.string().min(1).max(4_096) })
  .strict();

/** 保留原消息回执示例，同时接受登录和创建订单业务明文。/ Keep the original message example while accepting login and create-order business plaintext. */
export const securePayloadSchema = z.union([
  messagePayloadSchema,
  businessPayloadSchema,
]);

/** 校验客户端提供的 P-256 公钥，私钥字段 d 不允许出现。/ Validate a client-supplied P-256 public key; the private-key field d is not allowed. */
export const publicJwkSchema = z
  .object({
    kty: z.literal('EC'),
    crv: z.literal('P-256'),
    x: z.base64url(),
    y: z.base64url(),
    alg: z.literal('ECDH-ES').optional(),
    use: z.literal('enc').optional(),
  })
  .strict();

/** 在公共 JWK 基础上要求服务端 kid 和显式加密用途。/ Extend a public JWK with the required server kid and explicit encryption usage. */
export const serverPublicJwkSchema = publicJwkSchema.extend({
  kid: z.string().min(1),
  alg: z.literal('ECDH-ES'),
  use: z.literal('enc'),
});

/** 校验服务端发布的 JWK 集合，支持少量当前及历史公钥。/ Validate the server-published JWK set, supporting a small ring of current and previous public keys. */
export const jwksSchema = z
  .object({ keys: z.array(serverPublicJwkSchema).min(1).max(4) })
  .strict();

/** 校验客户端收到的 challenge 响应。/ Validate a challenge response received by a client. */
export const challengeResponseSchema = z
  .object({
    nonce: nonceSchema,
    expiresAt: z.number().int().positive(),
    kid: z.string().min(1),
    audience: z.string().min(1),
    alg: z.literal('ECDH-ES'),
    enc: z.literal('A256GCM'),
  })
  .strict();

/** 校验 Flattened JWE JSON 结构；此结构检查本身不代表密文已经通过认证。/ Validate Flattened JWE JSON shape; structural validation alone does not authenticate ciphertext. */
export const flattenedJweSchema = z
  .object({
    protected: z.base64url().min(1),
    encrypted_key: z.base64url().optional(),
    iv: z.base64url(),
    ciphertext: z.base64url(),
    tag: z.base64url(),
    aad: z.base64url().optional(),
  })
  .strict();

/**
 * 校验消息端点的外层信封。requestId 是 16 字节随机值的 22 字符 Base64URL 编码，responseKey 是本次响应的临时公钥。
 * Validate the outer envelope for the message endpoint. requestId is a 22-character Base64URL encoding of 16 random bytes, and responseKey is the ephemeral public key for this response.
 */
export const secureEnvelopeSchema = z
  .object({
    nonce: nonceSchema,
    requestId: z.base64url().length(22),
    responseKey: publicJwkSchema,
    jwe: flattenedJweSchema,
  })
  .strict();

/** 从外层信封 Schema 推导的请求类型。/ Request type inferred from the outer-envelope schema. */
export type SecureRequestEnvelope = z.infer<typeof secureEnvelopeSchema>;

/** 校验服务端回执的接受状态和 ISO 日期时间。/ Validate the server receipt's acceptance state and ISO date-time. */
export const messageReceiptSchema = z
  .object({ accepted: z.literal(true), receivedAt: z.iso.datetime() })
  .strict();
