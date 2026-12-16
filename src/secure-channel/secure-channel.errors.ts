/*
 * 用途：集中创建安全通道的稳定客户端错误，避免调用方依赖底层密码学或存储异常文本。
 * Purpose: Centralize stable client-facing secure-channel errors so callers do not depend on low-level cryptographic or storage exception text.
 * 运行位置：NestJS 服务端请求处理过程中。
 * Runtime: During NestJS server request processing.
 */
import { BadRequestException, UnauthorizedException } from '@nestjs/common';

/**
 * 创建缺失或结构非法签名头的错误。
 * Create an error for missing or structurally invalid signature headers.
 * @returns 带稳定错误码的 401 异常。/ A 401 exception with a stable error code.
 */
export function signatureRequired(): UnauthorizedException {
  return new UnauthorizedException({
    code: 'SIGNATURE_REQUIRED',
    message: 'Signed request headers are required',
  });
}

/**
 * 创建统一签名失败错误，折叠未知 kid、MAC 不符和重放，避免形成预言机。
 * Create a uniform signature failure that folds unknown kids, MAC mismatches, and replays, avoiding an oracle.
 * @returns 带稳定错误码的 401 异常。/ A 401 exception with a stable error code.
 */
export function signatureInvalid(): UnauthorizedException {
  return new UnauthorizedException({
    code: 'SIGNATURE_INVALID',
    message: 'Request signature is invalid or already used',
  });
}

/**
 * 创建时间戳超窗错误。
 * Create a timestamp-out-of-window error.
 * @returns 带稳定错误码的 401 异常。/ A 401 exception with a stable error code.
 */
export function signatureExpired(): UnauthorizedException {
  return new UnauthorizedException({
    code: 'SIGNATURE_EXPIRED',
    message: 'Request timestamp is outside the accepted window',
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
