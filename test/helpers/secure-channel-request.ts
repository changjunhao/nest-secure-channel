/*
 * 用途：按真实客户端协议构造测试用加密请求，并保留用于验证响应的临时私钥。
 * Purpose: Build test encrypted requests using the real client protocol and retain the ephemeral private key needed to verify responses.
 * 运行位置：Vitest 单元和 e2e 测试进程；不启动独立服务。
 * Runtime: Vitest unit and e2e processes; no standalone service is started.
 */
import { randomBytes } from 'node:crypto';
import {
  calculateJwkThumbprint,
  CryptoKey,
  exportJWK,
  FlattenedEncrypt,
  generateKeyPair,
  importJWK,
  JWK,
} from 'jose';
import { createRequestAad } from '../../src/secure-channel/crypto/request-context.js';
import {
  secureEnvelopeSchema,
  SecureRequestEnvelope,
} from '../../src/secure-channel/secure-channel.schemas.js';
import {
  ChallengeResponse,
  SECURE_CHANNEL_PROTOCOL_VERSION,
} from '../../src/secure-channel/secure-channel.types.js';

/**
 * 测试请求及其响应解密材料。responsePrivateKey 仅用于测试内存，绝不能写入日志或提交真实私钥。
 * Test request and its response-decryption material. responsePrivateKey is test-only in-memory data; never log it or commit real private keys.
 */
export interface EncryptedTestRequest {
  envelope: SecureRequestEnvelope;
  responsePrivateKey: CryptoKey;
  responseKid: string;
}

/**
 * 生成 request ID 和临时响应密钥对，构造请求 AAD，再使用服务端公钥创建 Flattened JWE。
 * Generate a request ID and ephemeral response key pair, build request AAD, then create a Flattened JWE with the server public key.
 * @param serverJwk 从服务端 JWKS 获取的公共 JWK。/ Public JWK obtained from server JWKS.
 * @param challenge 服务端签发的一次性 challenge。/ Single-use challenge issued by the server.
 * @param message 要加密的测试消息。/ Test message to encrypt.
 * @returns 可提交的外层信封，以及验证响应所需的私钥和 kid。/ Submittable outer envelope plus the private key and kid needed to verify its response.
 */
export async function createEncryptedRequest(
  serverJwk: JWK,
  challenge: ChallengeResponse,
  message = 'sensitive payload',
): Promise<EncryptedTestRequest> {
  const serverKey = await importJWK(serverJwk, 'ECDH-ES');
  const responsePair = await generateKeyPair('ECDH-ES', {
    crv: 'P-256',
    extractable: true,
  });
  const responseKey = await exportJWK(responsePair.publicKey);
  const responseKid = await calculateJwkThumbprint(responseKey, 'sha256');
  const requestId = randomBytes(16).toString('base64url');
  const aad = createRequestAad({
    audience: challenge.audience,
    nonce: challenge.nonce,
    requestId,
    serverKid: challenge.kid,
    responseKeyThumbprint: responseKid,
  });
  const jwe = await new FlattenedEncrypt(
    new TextEncoder().encode(JSON.stringify({ message })),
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
    responseKey,
    jwe,
  });

  return { envelope, responsePrivateKey: responsePair.privateKey, responseKid };
}
