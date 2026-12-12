/*
 * 用途：提供一个最小的根路由，演示控制器如何通过依赖注入调用服务。
 * Purpose: Provide a minimal root route that demonstrates how a controller calls an injected service.
 * 运行位置：NestJS 服务端请求生命周期内。
 * Runtime: Inside the NestJS server request lifecycle.
 */
import { Controller, Get } from '@nestjs/common';
import { AppService } from './app.service.js';

/**
 * `@Controller()` 把此类标记为 HTTP 控制器；NestJS 会创建实例并自动注入所需服务。
 * `@Controller()` marks this class as an HTTP controller; NestJS creates it and injects its required services.
 */
@Controller()
export class AppController {
  /**
   * 接收由 NestJS 容器提供的应用服务，而不是在控制器中手动 new。
   * Receive the application service from NestJS instead of constructing it manually in the controller.
   * @param appService 提供根路由文本的服务。/ The service that supplies text for the root route.
   */
  constructor(private readonly appService: AppService) {}

  /**
   * 处理 GET `/`，并把业务文本的生成委托给 AppService。
   * Handle GET `/` and delegate generation of the response text to AppService.
   * @returns 返回给客户端的问候文本。/ The greeting returned to the client.
   */
  @Get()
  getHello(): string {
    return this.appService.getHello();
  }
}
