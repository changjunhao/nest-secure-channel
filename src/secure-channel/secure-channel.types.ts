/*
 * 用途：定义客户端、服务端和测试共享的安全通道协议常量与 TypeScript 数据契约。
 * Purpose: Define protocol constants and TypeScript data contracts shared by the client, server, and tests.
 * 运行位置：类型仅在编译期存在；常量会被服务端和 Node.js 客户端在运行时使用。
 * Runtime: Types exist at compile time; constants are used at runtime by the server and Node.js client.
 * 阅读导航：运行时输入校验见 secure-channel.schemas.ts，签名串组装见 signing/signature.ts。
 * Reading path: See secure-channel.schemas.ts for runtime validation and signing/signature.ts for canonical signature assembly.
 */
import type { JSONWebKeySet } from 'jose';
import type {
  BusinessPayload,
  BusinessResponse,
} from '../examples/business-example.schemas.js';

/**
 * 安全通道线协议版本。修改会改变客户端与服务端必须共同遵守的协议。
 * Wire-protocol version for the secure channel. Changing it changes the contract shared by clients and servers.
 */
export const SECURE_CHANNEL_PROTOCOL_VERSION = 2;

/** 请求保护档位：公开、默认明文加签名、敏感接口仅请求体加密。/ Request tiers: public, default plaintext with signature, and request-body-only encryption for sensitive endpoints. */
export type ChannelTier = 'public' | 'signed' | 'encrypted';

/** 验签通过后挂到请求上的已认证上下文。/ Authenticated context attached to the request after signature verification. */
export interface VerifiedChannelContext {
  kid: string;
  timestamp: number;
  nonce: string;
  method: string;
  target: string;
  tier: Exclude<ChannelTier, 'public'>;
}

/** 签名密钥环的配置条目；secret 为 Base64URL 编码的至少 32 字节密钥。/ Signing key ring entry; secret is a Base64URL-encoded key of at least 32 bytes. */
export interface SignatureKeyRingEntry {
  kid: string;
  secret: string;
}

/** 公开发现文档：客户端据此选择服务端加密公钥、签名密钥与 audience。/ Public discovery document used by clients to choose the server encryption key, signing key, and audience. */
export interface ChannelDiscovery {
  keys: JSONWebKeySet['keys'];
  activeKid: string;
  signingKids: string[];
  audience: string;
  signatureVersion: number;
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

/** 安全通道返回的明文回执或业务响应。/ Plaintext receipt or business response returned by the secure channel. */
export type SecureResponse = MessageReceipt | BusinessResponse;
