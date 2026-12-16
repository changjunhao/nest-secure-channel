/*
 * 用途：定义客户端、服务端和测试共享的安全通道协议常量与 TypeScript 数据契约。
 * Purpose: Define protocol constants and TypeScript data contracts shared by the client, server, and tests.
 * 运行位置：类型仅在编译期存在；常量会被服务端和 Node.js 客户端在运行时使用。
 * Runtime: Types exist at compile time; constants are used at runtime by the server and Node.js client.
 * 阅读导航：运行时输入校验见 secure-channel.schemas.ts，AAD 组装见 crypto/request-context.ts。
 * Reading path: See secure-channel.schemas.ts for runtime validation and crypto/request-context.ts for AAD construction.
 */
import type {
  BusinessPayload,
  BusinessResponse,
} from '../examples/business-example.schemas.js';

/**
 * 安全通道线协议版本及消息端点。修改这些值会改变客户端与服务端必须共同遵守的协议。
 * Wire-protocol version and message endpoint for the secure channel. Changing them changes the contract shared by clients and servers.
 */
export const SECURE_CHANNEL_PROTOCOL_VERSION = 1;
export const SECURE_CHANNEL_MESSAGE_METHOD = 'POST';
export const SECURE_CHANNEL_MESSAGE_PATH = '/v1/secure-channel/messages';

/**
 * 服务端为 challenge 保存的上下文，用来确保加密请求只能用于签发时指定的密钥、audience、方法和路径。
 * Server-side context stored for a challenge, ensuring an encrypted request is used only with the key, audience, method, and path assigned at issuance.
 * issuedAt 和 expiresAt 均为 Unix 毫秒时间戳。/ issuedAt and expiresAt are Unix timestamps in milliseconds.
 */
export interface ChallengeRecord {
  kid: string;
  audience: string;
  method: typeof SECURE_CHANNEL_MESSAGE_METHOD;
  path: typeof SECURE_CHANNEL_MESSAGE_PATH;
  issuedAt: number;
  expiresAt: number;
}

/**
 * 从存储读取的完整 challenge：key 定位 Redis 记录，raw 保留原始字符串供原子比较删除，record 是校验后的业务数据。
 * A complete challenge read from storage: key locates the Redis record, raw preserves the original string for atomic compare-and-delete, and record contains validated data.
 */
export interface StoredChallenge {
  key: string;
  raw: string;
  record: ChallengeRecord;
}

/**
 * 发给客户端的 challenge。nonce 是一次性随机数，kid 指定服务端密钥，alg/enc 告知客户端允许使用的 JWE 算法。
 * Challenge issued to a client. nonce is a single-use random value, kid selects the server key, and alg/enc specify the permitted JWE algorithms.
 * expiresAt 为 Unix 毫秒时间戳。/ expiresAt is a Unix timestamp in milliseconds.
 */
export interface ChallengeResponse {
  nonce: string;
  expiresAt: number;
  kid: string;
  audience: string;
  alg: 'ECDH-ES';
  enc: 'A256GCM';
}

/**
 * 请求 JWE 解密并认证后得到的业务消息。
 * Business message obtained after the request JWE has been decrypted and authenticated.
 */
export interface MessagePayload {
  message: string;
}

/**
 * 服务端处理后加密返回的回执；receivedAt 使用 ISO 8601 日期时间字符串。
 * Receipt encrypted by the server after processing; receivedAt is an ISO 8601 date-time string.
 */
export interface MessageReceipt {
  accepted: true;
  receivedAt: string;
}

/** 安全通道支持的原消息或业务明文。/ Original message or business plaintext supported by the secure channel. */
export type SecurePayload = MessagePayload | BusinessPayload;

/** 安全通道加密返回的原回执或业务响应。/ Original receipt or business response returned in an encrypted response. */
export type SecureResponse = MessageReceipt | BusinessResponse;
