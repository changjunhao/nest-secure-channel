/*
 * 用途：提供 Node.js 参考客户端，完成公开发现获取、请求头 HMAC 签名、明文响应解析，以及敏感接口的请求体 JWE 加密。
 * Purpose: Provide a Node.js reference client that obtains public discovery, signs requests with HMAC headers, parses plaintext responses, and encrypts request bodies for sensitive endpoints.
 * 运行位置：Node.js 调用方或 CLI 进程，不是 NestJS 服务端；示例命令为 `pnpm client:exchange`。
 * Runtime: A Node.js caller or CLI process, not the NestJS server; run the example with `pnpm client:exchange`.
 * 阅读导航：共享签名串与摘要规则见 src/secure-channel/signing/signature.ts。
 * Reading path: See src/secure-channel/signing/signature.ts for shared signature-base and digest rules.
 */
import { randomBytes } from 'node:crypto';
import type { ZodType } from 'zod';
import { FlattenedEncrypt, importJWK } from 'jose';
import {
  createOrderResponseSchema,
  CreateOrderRequest,
  CreateOrderResponse,
  loginResponseSchema,
  LoginResponse,
} from '../../src/examples/business-example.schemas.js';
import {
  channelDiscoverySchema,
  messageReceiptSchema,
} from '../../src/secure-channel/secure-channel.schemas.js';
import {
  ChannelDiscovery,
  MessageReceipt,
  SECURE_CHANNEL_PROTOCOL_VERSION,
} from '../../src/secure-channel/secure-channel.types.js';
import {
  SIGNATURE_HEADERS,
  computeSignature,
  createSignatureBase,
  hashBody,
} from '../../src/secure-channel/signing/signature.js';

/** 客户端签名密钥配置；secret 为 Base64URL 编码的共享密钥。/ Client signing key configuration; secret is a Base64URL-encoded shared key. */
export interface SigningKeyConfig {
  kid: string;
  secret: string;
}

/** 客户端连接、传输、签名和缓存选项。/ Connection, transport, signing, and cache options for the client. */
export interface SecureChannelClientOptions {
  /** 服务端基础 URL；生产连接必须使用 HTTPS。/ Server base URL; production connections must use HTTPS. */
  baseUrl: string;
  /** 仅允许 localhost、127.0.0.1 或 [::1] 使用 HTTP，不会放开普通远程 HTTP。/ Permit HTTP only for localhost, 127.0.0.1, or [::1]; never enables ordinary remote HTTP. */
  allowInsecureHttp?: boolean;
  /** 可注入的 fetch 实现，主要用于测试或自定义网络栈。/ Injectable fetch implementation, primarily for tests or a custom network stack. */
  fetch?: typeof fetch;
  /** 发现文档内存缓存时长，单位毫秒，默认 60000。/ In-memory discovery cache duration in milliseconds; defaults to 60000. */
  jwksCacheTtlMs?: number;
  /** 单次 HTTP 请求超时，单位毫秒，默认 5000。/ Timeout for each HTTP request in milliseconds; defaults to 5000. */
  requestTimeoutMs?: number;
  /** 本地配置的签名密钥列表，按优先级选择服务端接受的 kid。/ Locally configured signing keys, choosing the first kid accepted by the server. */
  signingKeys: SigningKeyConfig[];
}

/** 服务端返回的非 2xx 错误，携带稳定 problem code 便于上层分支处理。/ Non-2xx server error carrying the stable problem code for higher-level branching. */
export class SecureChannelRequestError extends Error {
  /**
   * @param status HTTP 状态码。/ HTTP status code.
   * @param code 稳定错误码。/ Stable error code.
   * @param requestId 服务端错误追踪标识。/ Server-side error tracking identifier.
   */
  constructor(
    readonly status: number,
    readonly code?: string,
    readonly requestId?: string,
  ) {
    super(
      code
        ? `Secure channel request failed with status ${status} (${code})`
        : `Secure channel request failed with status ${status}`,
    );
    this.name = 'SecureChannelRequestError';
  }
}

/** 解码并保存的本地签名密钥。/ Decoded local signing key retained in memory. */
interface LocalSigningKey {
  kid: string;
  secret: Buffer;
}

/**
 * 对服务端执行签名或加密请求，明文解析响应，并在内存中短暂缓存公开发现文档。
 * Perform signed or encrypted requests against a server, parse plaintext responses, and briefly cache the public discovery document in memory.
 * 签名只提高篡改、重放和协议逆向成本，不认证客户端身份，也不替代 TLS。/ Signatures only raise the cost of tampering, replay, and protocol reverse engineering; they do not authenticate clients or replace TLS.
 */
export class SecureChannelClient {
  private readonly baseUrl: URL;
  private readonly fetchImpl: typeof fetch;
  private readonly discoveryCacheTtlMs: number;
  private readonly requestTimeoutMs: number;
  private readonly signingKeys: LocalSigningKey[];
  private cachedDiscovery?: { value: ChannelDiscovery; expiresAt: number };

  /**
   * 解析配置并强制传输安全规则。HTTP 例外只适用于显式开启选项的回环开发地址。
   * Parse options and enforce transport rules. The HTTP exception applies only to loopback development addresses with the option explicitly enabled.
   * @param options 基础 URL、fetch、缓存、超时和签名密钥选项。/ Base URL, fetch, cache, timeout, and signing-key options.
   * @throws 非 HTTPS 且不属于允许的回环 HTTP 地址，或缺少签名密钥时抛出错误。/ Throws for non-HTTPS URLs outside the permitted loopback exception or when signing keys are missing.
   */
  constructor(options: SecureChannelClientOptions) {
    this.baseUrl = new URL(options.baseUrl);
    const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(
      this.baseUrl.hostname,
    );
    if (
      this.baseUrl.protocol !== 'https:' &&
      !(
        this.baseUrl.protocol === 'http:' &&
        options.allowInsecureHttp &&
        loopback
      )
    ) {
      throw new Error(
        'HTTPS is required except for explicit loopback development',
      );
    }
    if (!options.signingKeys?.length) {
      throw new Error('At least one signing key is required');
    }
    this.fetchImpl = options.fetch ?? fetch;
    this.discoveryCacheTtlMs = options.jwksCacheTtlMs ?? 60_000;
    this.requestTimeoutMs = options.requestTimeoutMs ?? 5_000;
    this.signingKeys = options.signingKeys.map(({ kid, secret }) => ({
      kid,
      secret: Buffer.from(secret, 'base64url'),
    }));
  }

  /** 发送明文签名消息示例。/ Send a plaintext signed message example. */
  async sendMessage(message: string): Promise<MessageReceipt> {
    return this.signedRequest(
      'POST',
      '/v1/examples/messages',
      { message },
      messageReceiptSchema,
    );
  }

  /** 使用加密档登录；凭据只出现在 JWE 请求体中，响应为明文。/ Log in with the encrypted tier; credentials appear only inside the JWE request body while the response is plaintext. */
  async login(email: string, password: string): Promise<LoginResponse> {
    return this.encryptedRequest(
      '/v1/examples/login',
      { action: 'login', email, password },
      loginResponseSchema,
    );
  }

  /** 使用登录令牌和独立幂等键以默认签名档创建订单；令牌放在 Authorization 头。/ Create an order with the default signed tier using a login token and separate idempotency key; the token travels in the Authorization header. */
  async createOrder(
    input: Omit<CreateOrderRequest, 'action'> & { accessToken: string },
  ): Promise<CreateOrderResponse> {
    return this.signedRequest(
      'POST',
      '/v1/examples/orders',
      {
        action: 'create-order',
        idempotencyKey: input.idempotencyKey,
        amount: input.amount,
        currency: input.currency,
      },
      createOrderResponseSchema,
      { authorization: `Bearer ${input.accessToken}` },
    );
  }

  /**
   * 发送默认签名档请求：明文 JSON 请求体 + 4 个签名头，响应按业务 Schema 明文解析。
   * Send a default signed-tier request: plaintext JSON body with four signature headers, parsing the plaintext response with the business schema.
   * @param method HTTP 方法。/ HTTP method.
   * @param path 相对基础 URL 的路径。/ Path relative to the base URL.
   * @param payload 可选请求体；undefined 表示空体请求。/ Optional body; undefined means an empty-body request.
   * @param schema 响应 Schema。/ Response schema.
   * @param extraHeaders 额外请求头，例如 Authorization。/ Extra headers such as Authorization.
   * @returns 解析后的明文响应。/ Parsed plaintext response.
   */
  private async signedRequest<T>(
    method: string,
    path: string,
    payload: unknown,
    schema: ZodType<T>,
    extraHeaders: Record<string, string> = {},
  ): Promise<T> {
    const rawBody = payload === undefined ? undefined : JSON.stringify(payload);
    return this.requestWithSignature(
      method,
      path,
      rawBody,
      schema,
      extraHeaders,
    );
  }

  /**
   * 发送加密档请求：将明文 payload 加密为 Flattened JWE 作为请求体，再对 JWE 原始字节签名。
   * Send an encrypted-tier request: encrypt plaintext payload into a Flattened JWE body, then sign the raw JWE bytes.
   * @param path 相对基础 URL 的路径。/ Path relative to the base URL.
   * @param payload 敏感业务明文。/ Sensitive business plaintext.
   * @param schema 明文响应 Schema。/ Plaintext response schema.
   * @returns 解析后的明文响应。/ Parsed plaintext response.
   */
  private async encryptedRequest<T>(
    path: string,
    payload: unknown,
    schema: ZodType<T>,
  ): Promise<T> {
    const discovery = await this.getDiscovery();
    const serverJwk = discovery.keys.find(
      ({ kid }) => kid === discovery.activeKid,
    );
    if (!serverJwk) {
      throw new Error('Discovery document is missing the active key');
    }
    const serverKey = await importJWK(serverJwk, 'ECDH-ES');
    const jwe = await new FlattenedEncrypt(
      new TextEncoder().encode(JSON.stringify(payload)),
    )
      .setProtectedHeader({
        alg: 'ECDH-ES',
        enc: 'A256GCM',
        kid: discovery.activeKid,
        v: SECURE_CHANNEL_PROTOCOL_VERSION,
      })
      .encrypt(serverKey);

    return this.requestWithSignature('POST', path, JSON.stringify(jwe), schema);
  }

  /**
   * 对实际发送的原始字节签名并执行一次 HTTP 请求；不自动重试已提交的请求。
   * Sign the exact bytes sent and perform one HTTP request; submitted requests are never retried automatically.
   * @param method HTTP 方法。/ HTTP method.
   * @param path 相对路径。/ Relative path.
   * @param rawBody 已序列化的原始请求体；undefined 表示无 body。/ Already serialized raw body; undefined means no body.
   * @param schema 响应 Schema。/ Response schema.
   * @param extraHeaders 额外请求头。/ Extra headers.
   * @returns 解析后的明文响应。/ Parsed plaintext response.
   */
  private async requestWithSignature<T>(
    method: string,
    path: string,
    rawBody: string | undefined,
    schema: ZodType<T>,
    extraHeaders: Record<string, string> = {},
  ): Promise<T> {
    const url = new URL(path, this.baseUrl);
    const discovery = await this.getDiscovery();
    const signingKey = this.pickSigningKey(discovery);
    const timestamp = Date.now();
    const nonce = randomBytes(16).toString('base64url');
    const bodyBytes =
      rawBody === undefined ? undefined : Buffer.from(rawBody, 'utf8');
    const base = createSignatureBase({
      audience: discovery.audience,
      kid: signingKey.kid,
      timestamp: String(timestamp),
      nonce,
      method,
      target: `${url.pathname}${url.search}`,
      bodyDigest: hashBody(bodyBytes),
    });
    const signature = computeSignature(signingKey.secret, base);
    const headers: Record<string, string> = {
      accept: 'application/json',
      [SIGNATURE_HEADERS.kid]: signingKey.kid,
      [SIGNATURE_HEADERS.timestamp]: String(timestamp),
      [SIGNATURE_HEADERS.nonce]: nonce,
      [SIGNATURE_HEADERS.signature]: signature,
      ...extraHeaders,
    };
    if (rawBody !== undefined) {
      headers['content-type'] = 'application/json';
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.requestTimeoutMs);
    try {
      const response = await this.fetchImpl(url, {
        method,
        headers,
        body: rawBody,
        signal: controller.signal,
      });
      if (!response.ok) {
        let code: string | undefined;
        let requestId: string | undefined;
        try {
          const problem = (await response.json()) as Record<string, unknown>;
          if (typeof problem.code === 'string') code = problem.code;
          if (typeof problem.requestId === 'string') {
            requestId = problem.requestId;
          }
        } catch {
          // 非 JSON 错误响应只保留状态码，避免泄露底层细节。/ Non-JSON error responses keep only the status code to avoid leaking low-level details.
        }
        throw new SecureChannelRequestError(response.status, code, requestId);
      }
      return schema.parse(await response.json());
    } finally {
      clearTimeout(timeout);
    }
  }

  /**
   * 返回未过期的公开发现缓存，或从服务端获取并校验新的发现文档。
   * Return an unexpired discovery cache or obtain and validate a fresh discovery document from the server.
   * @param force 为 true 时绕过缓存。/ Bypass the cache when true.
   * @returns 已通过 Schema 校验的发现文档。/ Schema-validated discovery document.
   */
  private async getDiscovery(force = false): Promise<ChannelDiscovery> {
    if (
      !force &&
      this.cachedDiscovery &&
      this.cachedDiscovery.expiresAt > Date.now()
    ) {
      return this.cachedDiscovery.value;
    }
    const value = channelDiscoverySchema.parse(
      await this.fetchJson('/v1/secure-channel/keys'),
    );
    this.cachedDiscovery = {
      value,
      expiresAt: Date.now() + this.discoveryCacheTtlMs,
    };
    return value;
  }

  /**
   * 在本地密钥中选择第一个服务端当前接受的 kid，以兼容轮换期。
   * Choose the first local key whose kid is currently accepted by the server, supporting rotation windows.
   * @param discovery 服务端发现文档。/ Server discovery document.
   * @returns 匹配的本地签名密钥。/ Matching local signing key.
   */
  private pickSigningKey(discovery: ChannelDiscovery): LocalSigningKey {
    const accepted = new Set(discovery.signingKids);
    const matched = this.signingKeys.find(({ kid }) => accepted.has(kid));
    if (!matched) {
      throw new Error('No configured signing key is accepted by the server');
    }
    return matched;
  }

  /**
   * 获取公开发现文档；失败时只暴露状态码。
   * Fetch the public discovery document; failures expose only the status code.
   * @param path 相对路径。/ Relative path.
   * @returns 尚未绑定具体类型的 JSON 数据。/ Untyped JSON data.
   */
  private async fetchJson(path: string): Promise<unknown> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.requestTimeoutMs);
    try {
      const response = await this.fetchImpl(new URL(path, this.baseUrl), {
        headers: { accept: 'application/json' },
        signal: controller.signal,
      });
      if (!response.ok) {
        throw new SecureChannelRequestError(response.status);
      }
      return await response.json();
    } finally {
      clearTimeout(timeout);
    }
  }
}
