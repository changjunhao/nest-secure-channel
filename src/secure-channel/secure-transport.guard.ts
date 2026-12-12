/*
 * 用途：在生产环境拒绝未被识别为 HTTPS 的安全通道请求。
 * Purpose: Reject secure-channel requests not recognized as HTTPS in production.
 * 运行位置：NestJS 服务端 Guard 阶段，在 Controller 和 Service 之前执行。
 * Runtime: The NestJS guard stage, before controllers and services execute.
 */
import {
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  Injectable,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { NodeRequest } from '@nestjs/platform-node';
import { Environment } from '../config/environment.js';

/**
 * 检查传输层是否被 NodeAdapter 识别为安全连接。本 Guard 不建立 TLS，request.secure 依赖实际 TLS 终止和正确的可信代理配置。
 * Check whether NodeAdapter recognizes the transport as secure. This guard does not establish TLS; request.secure depends on actual TLS termination and correct trusted-proxy configuration.
 */
@Injectable()
export class SecureTransportGuard implements CanActivate {
  /** @param config 提供 NODE_ENV 的配置服务。/ Configuration service supplying NODE_ENV. */
  constructor(private readonly config: ConfigService<Environment, true>) {}

  /**
   * 生产环境且 request.secure 为 false 时拒绝请求；开发和测试环境不执行此 HTTPS 强制检查。
   * Reject a request when NODE_ENV is production and request.secure is false; development and tests do not enforce this HTTPS check.
   * @param context 当前 NestJS HTTP 执行上下文。/ Current NestJS HTTP execution context.
   * @returns 允许继续执行时为 true；拒绝时抛出异常而不返回 false。/ True to continue; rejected requests throw rather than returning false.
   * @throws 生产环境未使用 HTTPS 时抛出 403。/ Throws 403 when production traffic is not recognized as HTTPS.
   */
  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest<NodeRequest>();
    if (
      this.config.getOrThrow('NODE_ENV') === 'production' &&
      !request.secure
    ) {
      throw new ForbiddenException({
        code: 'HTTPS_REQUIRED',
        message: 'HTTPS is required',
      });
    }
    return true;
  }
}
