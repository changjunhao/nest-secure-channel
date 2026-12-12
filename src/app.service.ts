/*
 * 用途：提供示例业务服务，展示 NestJS Provider 的最小形态。
 * Purpose: Provide a sample business service that demonstrates a minimal NestJS provider.
 * 运行位置：NestJS 服务端依赖注入容器内。
 * Runtime: Inside the NestJS server dependency-injection container.
 */
import { Injectable } from '@nestjs/common';

/**
 * `@Injectable()` 允许 NestJS 创建此类并注入到控制器或其他服务。
 * `@Injectable()` lets NestJS create this class and inject it into controllers or other services.
 */
@Injectable()
export class AppService {
  /**
   * 返回示例问候语。
   * Return the sample greeting.
   * @returns 固定的问候文本。/ The fixed greeting text.
   */
  getHello(): string {
    return 'Hello World!';
  }
}
