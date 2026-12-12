/*
 * 用途：集中创建安全通道的稳定客户端错误，避免调用方依赖底层密码学或存储异常文本。
 * Purpose: Centralize stable client-facing secure-channel errors so callers do not depend on low-level cryptographic or storage exception text.
 * 运行位置：NestJS 服务端请求处理过程中。
 * Runtime: During NestJS server request processing.
 */
import { BadRequestException } from '@nestjs/common';

/**
 * 创建统一 challenge 错误，不区分过期、已消费或上下文不匹配，减少可被利用的信息差异。
 * Create a uniform challenge error without distinguishing expiry, consumption, or context mismatch, reducing informative differences available to attackers.
 * @returns 带稳定错误码的 400 异常。/ A 400 exception with a stable error code.
 */
export function invalidChallenge(): BadRequestException {
  return new BadRequestException({
    code: 'CHALLENGE_INVALID',
    message: 'Challenge is invalid, expired, or already consumed',
  });
}

/**
 * 创建统一认证失败错误，隐藏 JOSE 解密、头部或 AAD 校验的具体失败原因。
 * Create a uniform authentication failure that hides the specific JOSE decryption, header, or AAD validation failure.
 * @returns 带稳定错误码的 400 异常。/ A 400 exception with a stable error code.
 */
export function invalidEncryptedRequest(): BadRequestException {
  return new BadRequestException({
    code: 'INVALID_ENCRYPTED_REQUEST',
    message: 'Encrypted request could not be authenticated',
  });
}

/**
 * 创建外层信封结构或查询上下文无效的错误。
 * Create an error for an invalid outer-envelope structure or query context.
 * @returns 带稳定错误码的 400 异常。/ A 400 exception with a stable error code.
 */
export function invalidEnvelope(): BadRequestException {
  return new BadRequestException({
    code: 'INVALID_ENVELOPE',
    message: 'Request envelope is invalid',
  });
}
