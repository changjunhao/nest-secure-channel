/*
 * 用途：按真实客户端协议构造签名请求头、发送签名请求，并构造加密档的 Flattened JWE 请求体。
 * Purpose: Build signature headers, send signed requests, and construct encrypted-tier Flattened JWE bodies following the real client protocol.
 * 运行位置：Vitest 单元和 e2e 测试进程；不启动独立服务。
 * Runtime: Vitest unit and e2e processes; no standalone service is started.
 */
import { randomBytes } from 'node:crypto';
import { FlattenedEncrypt, importJWK, JWK } from 'jose';
import {
  SIGNATURE_HEADERS,
  computeSignature,
  createSignatureBase,
  hashBody,
} from '../../src/secure-channel/signing/signature.js';
import { SECURE_CHANNEL_PROTOCOL_VERSION } from '../../src/secure-channel/secure-channel.types.js';

/** 构造签名头所需参数。/ Parameters needed to build signature headers. */
export interface SignatureHeaderOptions {
  method: string;
  target: string;
  rawBody?: string;
  audience?: string;
  kid: string;
  secret: string;
  timestamp?: number;
  nonce?: string;
}

/**
 * 生成 4 个合法签名请求头；测试可覆盖 timestamp、nonce 或 kid 模拟篡改/重放。
 * Produce four valid signature headers; tests may override timestamp, nonce, or kid to simulate tampering or replay.
 * @param options 方法、目标、原始 body 与密钥参数。/ Method, target, raw body, and key parameters.
 * @returns 小写请求头对象。/ Lowercase header object.
 */
export function createSignatureHeaders(
  options: SignatureHeaderOptions,
): Record<string, string> {
  const timestamp = options.timestamp ?? Date.now();
  const nonce = options.nonce ?? randomBytes(16).toString('base64url');
  const base = createSignatureBase({
    audience: options.audience ?? 'nest-secure-channel',
    kid: options.kid,
    timestamp: String(timestamp),
    nonce,
    method: options.method,
    target: options.target,
    bodyDigest: hashBody(
      options.rawBody === undefined
        ? undefined
        : Buffer.from(options.rawBody, 'utf8'),
    ),
  });
  const signature = computeSignature(
    Buffer.from(options.secret, 'base64url'),
    base,
  );
  return {
    [SIGNATURE_HEADERS.kid]: options.kid,
    [SIGNATURE_HEADERS.timestamp]: String(timestamp),
    [SIGNATURE_HEADERS.nonce]: nonce,
    [SIGNATURE_HEADERS.signature]: signature,
  };
}

/** 发送签名 HTTP 请求的选项。/ Options for sending a signed HTTP request. */
export interface SendSignedOptions extends Omit<
  SignatureHeaderOptions,
  'target' | 'method' | 'rawBody'
> {
  method?: string;
  path: string;
  body?: string;
  omitSignatureHeaders?: boolean;
  headers?: Record<string, string>;
  tamperHeaders?: (headers: Record<string, string>) => Record<string, string>;
}

/**
 * 向测试应用发送一次签名请求；默认按是否有 body 选择 POST/GET，并对实际发送的 body 签名。
 * Send one signed request to a test application; choose POST/GET from whether a body exists and sign the exact body sent.
 * @param baseUrl 测试应用 URL。/ Test application URL.
 * @param options 路径、body、密钥和可选头篡改。/ Path, body, key, and optional header tampering.
 * @returns fetch 的原始响应。/ Raw fetch response.
 */
export function sendSigned(baseUrl: string, options: SendSignedOptions) {
  const method =
    options.method ?? (options.body === undefined ? 'GET' : 'POST');
  let signatureHeaders = createSignatureHeaders({
    method,
    target: options.path,
    rawBody: options.body,
    audience: options.audience,
    kid: options.kid,
    secret: options.secret,
    timestamp: options.timestamp,
    nonce: options.nonce,
  });
  if (options.tamperHeaders) {
    signatureHeaders = options.tamperHeaders(signatureHeaders);
  }
  const headers: Record<string, string> = {
    ...(options.body === undefined
      ? {}
      : { 'content-type': 'application/json' }),
    ...(options.omitSignatureHeaders ? {} : signatureHeaders),
    ...options.headers,
  };
  return fetch(`${baseUrl}${options.path}`, {
    method,
    headers,
    body: options.body,
  });
}

/**
 * 使用服务端公钥构造加密档请求 JWE（无 AAD，协议版本 2）。
 * Build an encrypted-tier request JWE with the server public key (no AAD, protocol version 2).
 * @param serverJwk 服务端活动加密公钥。/ Server active encryption public key.
 * @param payload 要放入 JWE 明文的业务数据。/ Business data placed in the JWE plaintext.
 * @returns Flattened JWE JSON。/ Flattened JWE JSON.
 */
export async function createSealedRequest(serverJwk: JWK, payload: unknown) {
  if (!serverJwk.kid) {
    throw new Error('Server JWK is missing kid');
  }
  const serverKey = await importJWK(serverJwk, 'ECDH-ES');
  return new FlattenedEncrypt(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({
      alg: 'ECDH-ES',
      enc: 'A256GCM',
      kid: serverJwk.kid,
      v: SECURE_CHANNEL_PROTOCOL_VERSION,
    })
    .encrypt(serverKey);
}
