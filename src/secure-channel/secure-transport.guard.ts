import {
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  Injectable,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { NodeRequest } from '@nestjs/platform-node';
import { Environment } from '../config/environment.js';

@Injectable()
export class SecureTransportGuard implements CanActivate {
  constructor(private readonly config: ConfigService<Environment, true>) {}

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
