/*
 * 用途：验证示例控制器能从 NestJS 测试容器获得依赖并返回预期文本。
 * Purpose: Verify that the sample controller receives its dependencies from a NestJS testing module and returns the expected text.
 * 运行位置：Vitest 单元测试进程，不启动真实 HTTP 端口。
 * Runtime: The Vitest unit-test process; no real HTTP port is opened.
 */
import { Test, TestingModule } from '@nestjs/testing';
import { AppController } from './app.controller.js';
import { AppService } from './app.service.js';

describe('AppController', () => {
  let appController: AppController;

  // 每个用例都创建独立测试模块，避免可变依赖在用例之间泄漏。
  // Create an isolated testing module for each case so mutable dependencies cannot leak between cases.
  beforeEach(async () => {
    const app: TestingModule = await Test.createTestingModule({
      controllers: [AppController],
      providers: [AppService],
    }).compile();

    appController = app.get<AppController>(AppController);
  });

  describe('root', () => {
    it('should return "Hello World!"', () => {
      expect(appController.getHello()).toBe('Hello World!');
    });
  });
});
