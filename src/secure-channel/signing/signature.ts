/*
 * 用途：定义签名请求头常量、原始 body 摘要、规范化签名串和 HMAC-SHA256 计算/校验，服务端、Node 客户端和测试共用。
 * Purpose: Define signature header names, raw body digest, canonical signature base, and HMAC-SHA256 sign/verify shared by the server, Node client, and tests.
 * 运行位置：服务端 Guard、Node.js 客户端和 Vitest 测试进程。
 * Runtime: Server guard, Node.js client, and Vitest test processes.
 */
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

/** 固定签名请求头名，均以小写形式与 Node 的 req.headers 对齐。/ Fixed signature header names, lowercase to match Node's req.headers. */
export const SIGNATURE_HEADERS = {
  kid: 'x-sc-kid',
  timestamp: 'x-sc-timestamp',
  nonce: 'x-sc-nonce',
  signature: 'x-sc-signature',
} as const;

/** 规范化签名串的域分隔符与版本号；修改会改变线协议，必须双端同步升级。/ Domain separator and version for the canonical base; changing them changes the wire protocol and requires upgrading both sides. */
export const SIGNATURE_DOMAIN = 'nest-secure-channel/signature';
export const SIGNATURE_VERSION = 1;

/** 空请求体摘要的共享零长度缓冲，避免每次请求重新分配。/ Shared zero-length buffer for empty-body digests, avoiding per-request allocation. */
const EMPTY_BODY = Buffer.alloc(0);

/** 构造规范化签名串所需字段。/ Fields required to build the canonical signature base. */
export interface SignatureBaseContext {
  audience: string;
  kid: string;
  timestamp: string;
  nonce: string;
  method: string;
  target: string;
  bodyDigest: string;
}

/**
 * 计算原始请求体字节的 Base64URL SHA-256 摘要；undefined 视为空体，与 GET 请求一致。
 * Compute the Base64URL SHA-256 digest of the raw request body bytes; undefined means an empty body, matching GET requests.
 * @param rawBody 实际发送或接收的原始字节。/ Raw bytes actually sent or received.
 * @returns 43 字符 Base64URL 摘要。/ 43-character Base64URL digest.
 */
export function hashBody(rawBody?: Uint8Array): string {
  return createHash('sha256')
    .update(rawBody ?? EMPTY_BODY)
    .digest('base64url');
}

/**
 * 按固定数组顺序构造规范化签名串；字段顺序与域分隔符属于线协议，不能随意调整。
 * Build the canonical signature base in fixed array order; field order and the domain separator are part of the wire protocol and must not change casually.
 * @param context 签名上下文。/ Signature context.
 * @returns UTF-8 编码的规范化签名字节。/ UTF-8 encoded canonical signature bytes.
 */
export function createSignatureBase(context: SignatureBaseContext): Uint8Array {
  return new TextEncoder().encode(
    JSON.stringify([
      SIGNATURE_DOMAIN,
      SIGNATURE_VERSION,
      context.audience,
      context.kid,
      context.timestamp,
      context.nonce,
      context.method,
      context.target,
      context.bodyDigest,
    ]),
  );
}

/**
 * 使用 HMAC-SHA256 计算 Base64URL 签名。
 * Compute the Base64URL signature with HMAC-SHA256.
 * @param secret 已解码的共享密钥字节。/ Decoded shared secret bytes.
 * @param base 规范化签名字节。/ Canonical signature bytes.
 * @returns 43 字符 Base64URL 签名。/ 43-character Base64URL signature.
 */
export function computeSignature(secret: Uint8Array, base: Uint8Array): string {
  return createHmac('sha256', secret).update(base).digest('base64url');
}

/**
 * 以常量时间比较签名；长度不相等时直接返回 false，不泄露时序差异。
 * Compare signatures in constant time; mismatched lengths return false immediately without leaking timing differences.
 * @param secret 已解码的共享密钥字节。/ Decoded shared secret bytes.
 * @param base 规范化签名字节。/ Canonical signature bytes.
 * @param signature 客户端提供的签名。/ Signature supplied by the client.
 * @returns 签名匹配时为 true。/ True when the signature matches.
 */
export function verifySignature(
  secret: Uint8Array,
  base: Uint8Array,
  signature: string,
): boolean {
  const expected = Buffer.from(computeSignature(secret, base));
  const actual = Buffer.from(signature);
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}
