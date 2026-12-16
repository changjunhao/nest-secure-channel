/*
 * 用途：提供 Node.js 参考客户端，完成 JWKS 获取、challenge 申请、JWE 请求加密和响应认证解密。
 * Purpose: Provide a Node.js reference client that obtains JWKS, requests challenges, encrypts JWE requests, and authenticates/decrypts responses.
 * 运行位置：Node.js 调用方或 CLI 进程，不是 NestJS 服务端；示例命令为 `pnpm client:exchange`。
 * Runtime: A Node.js caller or CLI process, not the NestJS server; run the example with `pnpm client:exchange`.
 * 阅读导航：服务端对应流程见 src/secure-channel/secure-channel.service.ts。
 * Reading path: See src/secure-channel/secure-channel.service.ts for the corresponding server flow.
 */
import { randomBytes } from 'node:crypto';
import type { ZodType } from 'zod';
import {
  calculateJwkThumbprint,
  exportJWK,
  FlattenedEncrypt,
  flattenedDecrypt,
  generateKeyPair,
  importJWK,
  JSONWebKeySet,
} from 'jose';
import {
  createOrderResponseSchema,
  CreateOrderRequest,
  CreateOrderResponse,
  loginResponseSchema,
  LoginResponse,
} from '../../src/examples/business-example.schemas.js';
import {
  bytesEqual,
  createRequestAad,
  createResponseAad,
} from '../../src/secure-channel/crypto/request-context.js';
import {
  challengeResponseSchema,
  flattenedJweSchema,
  jwksSchema,
  messageReceiptSchema,
  secureEnvelopeSchema,
  securePayloadSchema,
} from '../../src/secure-channel/secure-channel.schemas.js';
import {
  MessageReceipt,
  SecurePayload,
  SECURE_CHANNEL_PROTOCOL_VERSION,
} from '../../src/secure-channel/secure-channel.types.js';

/** 客户端连接、传输和缓存选项。/ Connection, transport, and cache options for the client. */
export interface SecureChannelClientOptions {
  /** 服务端基础 URL；生产连接必须使用 HTTPS。/ Server base URL; production connections must use HTTPS. */
  baseUrl: string;
  /** 仅允许 localhost、127.0.0.1 或 [::1] 使用 HTTP，不会放开普通远程 HTTP。/ Permit HTTP only for localhost, 127.0.0.1, or [::1]; never enables ordinary remote HTTP. */
  allowInsecureHttp?: boolean;
  /** 可注入的 fetch 实现，主要用于测试或自定义网络栈。/ Injectable fetch implementation, primarily for tests or a custom network stack. */
  fetch?: typeof fetch;
  /** JWKS 内存缓存时长，单位毫秒，默认 60000。/ In-memory JWKS cache duration in milliseconds; defaults to 60000. */
  jwksCacheTtlMs?: number;
  /** 单次 HTTP 请求超时，单位毫秒，默认 5000。/ Timeout for each HTTP request in milliseconds; defaults to 5000. */
  requestTimeoutMs?: number;
}

/**
 * 对服务端执行完整安全交换，并在内存中短暂缓存公钥。
 * Perform complete secure exchanges with a server and cache its public keys briefly in memory.
 * JWE 提供消息加密和上下文认证，但不替代 TLS，也不认证客户端身份。/ JWE encrypts messages and authenticates context, but does not replace TLS or authenticate client identity.
 */
export class SecureChannelClient {
  private readonly baseUrl: URL;
  private readonly fetchImpl: typeof fetch;
  private readonly jwksCacheTtlMs: number;
  private readonly requestTimeoutMs: number;
  private cachedJwks?: { value: JSONWebKeySet; expiresAt: number };

  /**
   * 解析配置并强制传输安全规则。HTTP 例外只适用于显式开启选项的回环开发地址。
   * Parse options and enforce transport rules. The HTTP exception applies only to loopback development addresses with the option explicitly enabled.
   * @param options 基础 URL、fetch、缓存和超时选项。/ Base URL, fetch, cache, and timeout options.
   * @throws 非 HTTPS 且不属于允许的回环 HTTP 地址时抛出错误。/ Throws for non-HTTPS URLs outside the permitted loopback HTTP exception.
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
    this.fetchImpl = options.fetch ?? fetch;
    this.jwksCacheTtlMs = options.jwksCacheTtlMs ?? 60_000;
    this.requestTimeoutMs = options.requestTimeoutMs ?? 5_000;
  }

  /** 发送原有文本消息示例。/ Send the original text-message example. */
  async sendMessage(message: string): Promise<MessageReceipt> {
    return this.exchange({ message }, messageReceiptSchema);
  }

  /** 使用原始演示凭据登录；凭据只出现在 JWE 明文中。/ Log in with raw demo credentials that appear only inside JWE plaintext. */
  async login(email: string, password: string): Promise<LoginResponse> {
    return this.exchange(
      { action: 'login', email, password },
      loginResponseSchema,
    );
  }

  /** 使用登录令牌和独立幂等键创建订单。/ Create an order with a login token and a separate idempotency key. */
  async createOrder(
    input: Omit<CreateOrderRequest, 'action'>,
  ): Promise<CreateOrderResponse> {
    return this.exchange(
      {
        action: 'create-order',
        accessToken: input.accessToken,
        idempotencyKey: input.idempotencyKey,
        amount: input.amount,
        currency: input.currency,
      },
      createOrderResponseSchema,
    );
  }

  /**
   * 执行一次完整协议时间线：获取 JWKS → 申请 challenge → 生成临时响应密钥和 request ID → 构造 AAD 并加密 → 提交信封 → 验证并解密响应。
   * Execute the full protocol timeline: obtain JWKS → request a challenge → generate an ephemeral response key pair and request ID → build AAD and encrypt → submit envelope → authenticate and decrypt response.
   * 响应私钥只保存在本次调用的内存变量中，不写盘也不随请求发送。/ The response private key exists only in this call's in-memory variables; it is neither persisted nor sent with the request.
   * @param payload 要放入 JWE 明文的业务数据。/ Business payload to place in JWE plaintext.
   * @param responseSchema 当前业务对应的严格响应 Schema。/ Strict response schema for the selected business operation.
   * @returns 通过结构、算法、头部和 AAD 校验的服务端响应。/ Server response validated for structure, algorithms, headers, and AAD.
   * @throws 网络、超时、服务端拒绝、未知密钥或响应认证失败时抛出错误；不会自动重试已提交的消息。/ Throws on network failure, timeout, server rejection, unknown keys, or response-authentication failure; submitted messages are never retried automatically.
   */
  private async exchange<T>(
    payload: SecurePayload,
    responseSchema: ZodType<T>,
  ): Promise<T> {
    // 三次 HTTP 请求依次为公钥、challenge 和加密消息；缓存有效时第一步可不发网络请求。
    // The three HTTP operations obtain keys, a challenge, and submit the encrypted message; the first may use cache.
    let jwks = await this.getJwks();
    const challenge = challengeResponseSchema.parse(
      await this.requestJson('/v1/secure-channel/challenges', {
        method: 'POST',
        body: JSON.stringify({}),
      }),
    );
    if (challenge.expiresAt <= Date.now()) {
      throw new Error('Received an expired challenge');
    }

    let serverJwk = jwks.keys.find(({ kid }) => kid === challenge.kid);
    // 未知 kid 可能表示服务端刚轮换密钥；只强制刷新 JWKS，不自动重试消息。
    // An unknown kid may indicate server key rotation; force a JWKS refresh only, never an automatic message retry.
    if (!serverJwk) {
      jwks = await this.getJwks(true);
      serverJwk = jwks.keys.find(({ kid }) => kid === challenge.kid);
    }
    if (!serverJwk) {
      throw new Error('Challenge references an unknown server key');
    }

    // 每次交换生成独立响应密钥对，并用公钥指纹把响应密钥绑定进请求 AAD。
    // Generate a fresh response key pair per exchange and bind its public thumbprint into request AAD.
    const responsePair = await generateKeyPair('ECDH-ES', { crv: 'P-256' });
    const responseJwk = await exportJWK(responsePair.publicKey);
    const responseKid = await calculateJwkThumbprint(responseJwk, 'sha256');
    const requestId = randomBytes(16).toString('base64url');
    const aad = createRequestAad({
      audience: challenge.audience,
      nonce: challenge.nonce,
      requestId,
      serverKid: challenge.kid,
      responseKeyThumbprint: responseKid,
    });
    const serverKey = await importJWK(serverJwk, 'ECDH-ES');
    const jwe = await new FlattenedEncrypt(
      new TextEncoder().encode(
        JSON.stringify(securePayloadSchema.parse(payload)),
      ),
    )
      .setProtectedHeader({
        alg: 'ECDH-ES',
        enc: 'A256GCM',
        kid: challenge.kid,
        v: SECURE_CHANNEL_PROTOCOL_VERSION,
      })
      .setAdditionalAuthenticatedData(aad)
      .encrypt(serverKey);
    const envelope = secureEnvelopeSchema.parse({
      nonce: challenge.nonce,
      requestId,
      responseKey: responseJwk,
      jwe,
    });
    const responseBody = flattenedJweSchema.parse(
      await this.requestJson('/v1/secure-channel/messages', {
        method: 'POST',
        body: JSON.stringify(envelope),
      }),
    );
    // 解密成功后仍必须核对算法、kid、版本和响应 AAD，防止响应被套用到其他交换。
    // After decryption, still verify algorithms, kid, version, and response AAD to prevent transplanting a response onto another exchange.
    const decrypted = await flattenedDecrypt(
      responseBody,
      responsePair.privateKey,
      {
        keyManagementAlgorithms: ['ECDH-ES'],
        contentEncryptionAlgorithms: ['A256GCM'],
        maxDecompressedLength: 0,
      },
    );
    const header = decrypted.protectedHeader;
    if (
      header?.alg !== 'ECDH-ES' ||
      header.enc !== 'A256GCM' ||
      header.kid !== responseKid ||
      header.v !== SECURE_CHANNEL_PROTOCOL_VERSION ||
      header.crit ||
      header.zip ||
      decrypted.sharedUnprotectedHeader ||
      decrypted.unprotectedHeader ||
      !bytesEqual(
        decrypted.additionalAuthenticatedData,
        createResponseAad({
          audience: challenge.audience,
          nonce: challenge.nonce,
          requestId,
        }),
      )
    ) {
      throw new Error('Response authentication context is invalid');
    }

    return responseSchema.parse(
      JSON.parse(new TextDecoder().decode(decrypted.plaintext)),
    );
  }

  /**
   * 返回未过期的内存缓存，或从服务端获取并校验新的 JWKS。
   * Return an unexpired in-memory cache or obtain and validate a fresh JWKS from the server.
   * @param force 为 true 时绕过缓存，用于发现未知 kid 后刷新。/ Bypass cache when true, used after discovering an unknown kid.
   * @returns 已通过 Schema 校验的服务端公钥集合。/ Schema-validated server public key set.
   */
  private async getJwks(force = false): Promise<JSONWebKeySet> {
    if (!force && this.cachedJwks && this.cachedJwks.expiresAt > Date.now()) {
      return this.cachedJwks.value;
    }
    const value = jwksSchema.parse(
      await this.requestJson('/v1/secure-channel/keys'),
    );
    this.cachedJwks = {
      value,
      expiresAt: Date.now() + this.jwksCacheTtlMs,
    };
    return value;
  }

  /**
   * 发送一次带超时的 HTTP 请求并解析 JSON；非 2xx 状态只暴露状态码。
   * Send one HTTP request with a timeout and parse JSON; non-2xx failures expose only the status code.
   * @param path 相对于 baseUrl 的端点路径。/ Endpoint path resolved against baseUrl.
   * @param init 可选 HTTP 方法和 JSON 字符串请求体。/ Optional HTTP method and JSON string body.
   * @returns 尚未绑定具体类型的 JSON 数据，由调用方用 Zod 校验。/ Untyped JSON data that callers validate with Zod.
   * @throws 请求中止、网络失败或非 2xx 响应时抛出错误。/ Throws on abort, network failure, or a non-2xx response.
   */
  private async requestJson(
    path: string,
    init: { method?: string; body?: string } = {},
  ): Promise<unknown> {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.requestTimeoutMs);
    try {
      const response = await this.fetchImpl(new URL(path, this.baseUrl), {
        ...init,
        headers: {
          accept: 'application/json, application/jose+json',
          'content-type': 'application/json',
        },
        signal: controller.signal,
      });
      if (!response.ok) {
        throw new Error(
          `Secure channel request failed with status ${response.status}`,
        );
      }
      return await response.json();
    } finally {
      // 无论成功或失败都清理计时器，避免已完成请求留下无用任务。
      // Always clear the timer so completed requests do not leave unnecessary scheduled work.
      clearTimeout(timeout);
    }
  }
}
