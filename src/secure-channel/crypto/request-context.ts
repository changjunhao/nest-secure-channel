/*
 * 用途：确定性组装请求与响应的附加认证数据（AAD），把密文绑定到本次 HTTP 交换上下文。
 * Purpose: Deterministically build request and response Additional Authenticated Data (AAD), binding ciphertext to this HTTP exchange context.
 * 运行位置：NestJS 服务端、Node.js 客户端和测试进程共同使用。
 * Runtime: Shared by the NestJS server, Node.js client, and test processes.
 * 阅读导航：JWE 如何使用这些字节见 crypto/jwe-codec.service.ts 和 clients/node/secure-channel-client.ts。
 * Reading path: See crypto/jwe-codec.service.ts and clients/node/secure-channel-client.ts for JWE usage.
 */
import {
  SECURE_CHANNEL_MESSAGE_METHOD,
  SECURE_CHANNEL_MESSAGE_PATH,
} from '../secure-channel.types.js';

/**
 * 请求 AAD 的可变上下文字段；协议版本、方法和路径由创建函数加入。
 * Variable context fields for request AAD; the creation function adds the protocol version, method, and path.
 */
export interface RequestAadContext {
  audience: string;
  nonce: string;
  requestId: string;
  serverKid: string;
  responseKeyThumbprint: string;
}

/**
 * 响应 AAD 使用的原始交换标识，使响应不能被套用到另一请求。
 * Original exchange identifiers used in response AAD so a response cannot be transplanted onto another request.
 */
export interface ResponseAadContext {
  audience: string;
  nonce: string;
  requestId: string;
}

/**
 * 按固定数组顺序序列化请求上下文并编码为 UTF-8。AAD 会被 JWE 认证，但不会因此被加密；字段顺序属于线协议，不能随意调整。
 * Serialize request context in a fixed array order and encode it as UTF-8. JWE authenticates AAD but does not encrypt it; field order is part of the wire protocol and must not be changed casually.
 * @param context 本次请求及响应公钥的绑定信息。/ Binding information for this request and its response public key.
 * @returns 交给 JWE 的确定性 AAD 字节。/ Deterministic AAD bytes supplied to JWE.
 */
export function createRequestAad(context: RequestAadContext): Uint8Array {
  return new TextEncoder().encode(
    JSON.stringify([
      'nest-secure-channel/request',
      1,
      context.audience,
      context.nonce,
      context.requestId,
      SECURE_CHANNEL_MESSAGE_METHOD,
      SECURE_CHANNEL_MESSAGE_PATH,
      context.serverKid,
      context.responseKeyThumbprint,
    ]),
  );
}

/**
 * 使用独立域分隔字符串创建响应 AAD，并绑定原始 audience、nonce、request ID、方法和路径。
 * Create response AAD with a separate domain separator, binding the original audience, nonce, request ID, method, and path.
 * @param context 对应请求的交换标识。/ Exchange identifiers from the corresponding request.
 * @returns 用于认证响应上下文的确定性字节。/ Deterministic bytes used to authenticate the response context.
 */
export function createResponseAad(context: ResponseAadContext): Uint8Array {
  return new TextEncoder().encode(
    JSON.stringify([
      'nest-secure-channel/response',
      1,
      context.audience,
      context.nonce,
      context.requestId,
      SECURE_CHANNEL_MESSAGE_METHOD,
      SECURE_CHANNEL_MESSAGE_PATH,
    ]),
  );
}

/**
 * 比较两个字节数组是否完全相同；缺少实际 AAD 时返回 false。这只是普通一致性检查，不声称具备常量时间性质。
 * Compare two byte arrays for exact equality, returning false when actual AAD is absent. This is an ordinary equality check and makes no constant-time guarantee.
 * @param actual JWE 解密结果携带的 AAD。/ AAD carried by the JWE decryption result.
 * @param expected 本地根据可信上下文重建的 AAD。/ AAD rebuilt locally from the trusted context.
 * @returns 长度及每个字节均一致时为 true。/ True when lengths and every byte match.
 */
export function bytesEqual(
  actual: Uint8Array | undefined,
  expected: Uint8Array,
): boolean {
  if (!actual || actual.length !== expected.length) {
    return false;
  }
  return actual.every((value, index) => value === expected[index]);
}
