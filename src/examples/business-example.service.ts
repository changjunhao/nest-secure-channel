/*
 * 用途：提供登录和创建订单的内存业务示例，演示令牌认证与独立业务幂等键。
 * Purpose: Provide in-memory login and create-order examples demonstrating token authentication and separate business idempotency keys.
 * 运行位置：安全通道完成密文认证、payload 校验和 nonce 原子消费之后。
 * Runtime: After secure-channel ciphertext authentication, payload validation, and atomic nonce consumption.
 * 注意：固定凭据、进程内会话和订单仅用于本地演示，不能直接用于生产。
 * Note: Fixed credentials and in-memory sessions/orders are local demos only and are not production-ready.
 */
import {
  ConflictException,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { randomBytes, randomUUID } from 'node:crypto';
import {
  BusinessPayload,
  BusinessResponse,
  CreateOrderRequest,
  CreateOrderResponse,
  LoginRequest,
  LoginResponse,
} from './business-example.schemas.js';

export const DEMO_EMAIL = 'changjunhao@meimiao.net';
export const DEMO_PASSWORD = 'Life.like.summer.flowers';
const DEMO_TOKEN_TTL_SECONDS = 300;

interface DemoSession {
  email: string;
  expiresAt: number;
}

interface StoredOrder {
  amount: number;
  currency: 'CNY' | 'USD';
  response: CreateOrderResponse;
}

/** 内存业务处理器；安全通道只负责传输安全，登录和订单规则仍在业务层执行。/ In-memory business handler; transport security does not replace business authentication and order rules. */
@Injectable()
export class BusinessExampleService {
  private readonly sessions = new Map<string, DemoSession>();
  private readonly orders = new Map<string, StoredOrder>();

  /**
   * 按 action 分发已认证明文；创建订单时令牌由 Authorization 头单独传入，不在明文请求体中。
   * Dispatch authenticated plaintext by action; for orders, the token comes separately from the Authorization header rather than the plaintext body.
   * @param payload 已通过严格 Schema 校验的业务请求。/ Business request that has passed strict schema validation.
   * @param accessToken 受保护的 Bearer 会话令牌。/ Protected Bearer session token.
   * @returns 明文业务响应。/ Plaintext business response.
   */
  handle(payload: BusinessPayload, accessToken?: string): BusinessResponse {
    switch (payload.action) {
      case 'login':
        return this.login(payload);
      case 'create-order':
        return this.createOrder(payload, accessToken);
    }
  }

  /** 校验旧文章中的演示邮箱和密码，签发五分钟有效的随机会话令牌。/ Validate the article's demo credentials and issue a random session token valid for five minutes. */
  private login(request: LoginRequest): LoginResponse {
    if (request.email !== DEMO_EMAIL || request.password !== DEMO_PASSWORD) {
      throw new UnauthorizedException({
        code: 'INVALID_CREDENTIALS',
        message: 'Invalid email or password',
      });
    }

    const accessToken = randomBytes(32).toString('base64url');
    this.sessions.set(accessToken, {
      email: request.email,
      expiresAt: Date.now() + DEMO_TOKEN_TTL_SECONDS * 1_000,
    });
    return {
      action: 'login',
      accessToken,
      tokenType: 'Bearer',
      expiresIn: DEMO_TOKEN_TTL_SECONDS,
    };
  }

  /** 验证会话后创建订单；重复幂等键必须对应相同金额和币种，否则返回冲突。/ Validate the session before creating an order; a repeated key with different amount or currency conflicts. */
  private createOrder(
    request: CreateOrderRequest,
    accessToken?: string,
  ): CreateOrderResponse {
    const session = accessToken ? this.sessions.get(accessToken) : undefined;
    if (!session || session.expiresAt <= Date.now()) {
      if (accessToken) {
        this.sessions.delete(accessToken);
      }
      throw new UnauthorizedException({
        code: 'INVALID_ACCESS_TOKEN',
        message: 'Access token is invalid or expired',
      });
    }

    const idempotencyScope = `${session.email}:${request.idempotencyKey}`;
    const existing = this.orders.get(idempotencyScope);
    if (existing) {
      if (
        existing.amount !== request.amount ||
        existing.currency !== request.currency
      ) {
        throw new ConflictException({
          code: 'IDEMPOTENCY_CONFLICT',
          message: 'Idempotency key was already used for a different order',
        });
      }
      return { ...existing.response, idempotentReplay: true };
    }

    const response: CreateOrderResponse = {
      action: 'create-order',
      orderId: randomUUID(),
      amount: request.amount,
      currency: request.currency,
      status: 'created',
      createdAt: new Date().toISOString(),
      idempotentReplay: false,
    };
    this.orders.set(idempotencyScope, {
      amount: request.amount,
      currency: request.currency,
      response,
    });
    return response;
  }
}
