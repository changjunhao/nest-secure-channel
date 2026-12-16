/*
 * 用途：把安全通道端点异常转换为稳定、禁止缓存的 RFC Problem JSON 风格响应。
 * Purpose: Convert secure-channel endpoint exceptions into stable, non-cacheable RFC Problem JSON-style responses.
 * 运行位置：NestJS 服务端控制器异常处理阶段；早于控制器的 body parser 错误不会经过此 Filter。
 * Runtime: NestJS controller exception handling; body-parser errors raised before the controller do not pass through this filter.
 */
import { randomUUID } from 'node:crypto';
import {
  ArgumentsHost,
  Catch,
  ExceptionFilter,
  HttpException,
  HttpStatus,
} from '@nestjs/common';
import { NodeResponse } from '@nestjs/platform-node';

/**
 * 捕获路由处理链中的异常，并隐藏底层 JOSE、明文、nonce 和密钥细节。
 * Catch exceptions from the route pipeline without exposing low-level JOSE, plaintext, nonce, or key details.
 */
@Catch()
export class SecureChannelFilter implements ExceptionFilter {
  /**
   * 将异常映射为 HTTP 状态和通用错误码，再写入 application/problem+json。
   * Map an exception to an HTTP status and generic error code, then write application/problem+json.
   * @param exception 捕获的已知或未知异常。/ Known or unknown exception caught by NestJS.
   * @param host NestJS 执行上下文，用于取得当前 NodeResponse。/ NestJS execution context used to obtain the current NodeResponse.
   * @returns 无返回值；响应直接写入当前 HTTP 连接。/ No value; the response is written directly to the current HTTP connection.
   */
  catch(exception: unknown, host: ArgumentsHost): void {
    const response = host.switchToHttp().getResponse<NodeResponse>();
    const status =
      exception instanceof HttpException
        ? exception.getStatus()
        : HttpStatus.INTERNAL_SERVER_ERROR;
    const body =
      exception instanceof HttpException ? exception.getResponse() : null;
    const responseCode =
      typeof body === 'object' && body !== null && 'code' in body
        ? String(body.code)
        : undefined;
    const code =
      responseCode ??
      (status === HttpStatus.TOO_MANY_REQUESTS
        ? 'RATE_LIMITED'
        : status === HttpStatus.UNAUTHORIZED
          ? 'SIGNATURE_INVALID'
          : status === HttpStatus.BAD_REQUEST
            ? 'INVALID_ENVELOPE'
            : status === HttpStatus.SERVICE_UNAVAILABLE
              ? 'SECURE_CHANNEL_UNAVAILABLE'
              : status === HttpStatus.FORBIDDEN
                ? 'HTTPS_REQUIRED'
                : 'INTERNAL_ERROR');

    // 此 requestId 是服务端新生成的错误追踪标识，不是客户端 envelope 中经 AAD 绑定的 requestId。
    // This requestId is a fresh server-side error identifier, not the AAD-bound requestId from the client envelope.
    response
      .status(status)
      .set('Cache-Control', 'no-store')
      .type('application/problem+json')
      .send({
        type: 'about:blank',
        title: HttpStatus[status] ?? 'Error',
        status,
        code,
        requestId: randomUUID(),
      });
  }
}
