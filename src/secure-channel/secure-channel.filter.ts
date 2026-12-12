import { randomUUID } from 'node:crypto';
import {
  ArgumentsHost,
  Catch,
  ExceptionFilter,
  HttpException,
  HttpStatus,
} from '@nestjs/common';
import { NodeResponse } from '@nestjs/platform-node';

@Catch()
export class SecureChannelFilter implements ExceptionFilter {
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
        : status === HttpStatus.BAD_REQUEST
          ? 'INVALID_ENVELOPE'
          : status === HttpStatus.SERVICE_UNAVAILABLE
            ? 'SECURE_CHANNEL_UNAVAILABLE'
            : status === HttpStatus.FORBIDDEN
              ? 'HTTPS_REQUIRED'
              : 'INTERNAL_ERROR');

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
