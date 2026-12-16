/*
 * 用途：提供按接口重要性分档的示例路由：登录走加密档，订单、消息与目录走默认明文签名档，响应一律明文。
 * Purpose: Provide tiered example routes by endpoint sensitivity: login uses the encrypted tier, orders/messages/catalog use the default plaintext signed tier, and responses are always plaintext.
 * 运行位置：NestJS 服务端控制器层，位于 SecureChannelFilter 与分档 Guard 之后。
 * Runtime: NestJS controller layer, after SecureChannelFilter and tiered guards.
 */
import {
  Body,
  Controller,
  Get,
  Header,
  Headers,
  HttpCode,
  Post,
  UnauthorizedException,
  UseFilters,
} from '@nestjs/common';
import {
  createOrderRequestSchema,
  loginRequestSchema,
} from './business-example.schemas.js';
import type {
  CreateOrderRequest,
  CreateOrderResponse,
  LoginRequest,
  LoginResponse,
} from './business-example.schemas.js';
import { BusinessExampleService } from './business-example.service.js';
import {
  EncryptedChannel,
  SignedChannel,
} from '../secure-channel/policy/channel-tier.decorator.js';
import { SecureChannelFilter } from '../secure-channel/secure-channel.filter.js';
import { messagePayloadSchema } from '../secure-channel/secure-channel.schemas.js';
import type {
  MessagePayload,
  MessageReceipt,
} from '../secure-channel/secure-channel.types.js';

/**
 * 从 Authorization 头提取 Bearer 令牌；缺失或格式不符返回 undefined，由业务服务统一拒绝。
 * Extract the Bearer token from the Authorization header; missing or malformed values return undefined and are rejected uniformly by the business service.
 * @param authorization Authorization 头原始值。/ Raw Authorization header value.
 * @returns Bearer 令牌或 undefined。/ Bearer token or undefined.
 */
function extractBearerToken(authorization?: string): string | undefined {
  if (!authorization?.startsWith('Bearer ')) {
    return undefined;
  }
  const token = authorization.slice('Bearer '.length);
  return token.length > 0 ? token : undefined;
}

/**
 * 示例控制器按接口重要性显式分档：登录方法使用加密档，订单、消息与目录使用默认签名档。
 * The example controller declares tiers by endpoint sensitivity: login uses the encrypted tier while orders, messages, and catalog use the default signed tier.
 */
@Controller('/v1/examples')
@UseFilters(SecureChannelFilter)
export class ChannelExampleController {
  /** @param business 内存示例业务服务。/ In-memory example business service. */
  constructor(private readonly business: BusinessExampleService) {}

  /**
   * 加密档登录：密码只出现在 JWE 请求体内，响应明文返回短期令牌。
   * Encrypted-tier login: the password only appears inside the JWE request body, while the plaintext response returns a short-lived token.
   * @param body 解密并通过 Schema 校验的登录请求。/ Decrypted and schema-validated login request.
   * @returns 明文登录响应。/ Plaintext login response.
   */
  @Post('login')
  @EncryptedChannel()
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  login(
    @Body({ schema: loginRequestSchema }) body: LoginRequest,
  ): LoginResponse {
    return this.business.handle(body) as LoginResponse;
  }

  /**
   * 默认签名档下单：明文请求体只含订单字段，访问令牌放在 Authorization 头。
   * Default signed-tier order creation: the plaintext body contains only order fields, while the access token travels in the Authorization header.
   * @param body 通过 Schema 校验的订单请求。/ Schema-validated order request.
   * @param authorization Bearer 令牌请求头。/ Bearer token header.
   * @returns 明文订单响应。/ Plaintext order response.
   */
  @Post('orders')
  @SignedChannel()
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  createOrder(
    @Body({ schema: createOrderRequestSchema }) body: CreateOrderRequest,
    @Headers('authorization') authorization?: string,
  ): CreateOrderResponse {
    const accessToken = extractBearerToken(authorization);
    if (!accessToken) {
      throw new UnauthorizedException({
        code: 'INVALID_ACCESS_TOKEN',
        message: 'Access token is invalid or expired',
      });
    }
    return this.business.handle(body, accessToken) as CreateOrderResponse;
  }

  /**
   * 默认签名档消息回执，演示明文请求与明文响应。
   * Default signed-tier message receipt demonstrating plaintext requests and responses.
   * @param body 通过 Schema 校验的消息请求。/ Schema-validated message request.
   * @returns 明文回执。/ Plaintext receipt.
   */
  @Post('messages')
  @SignedChannel()
  @HttpCode(200)
  @Header('Cache-Control', 'no-store')
  messages(
    @Body({ schema: messagePayloadSchema }) _body: MessagePayload,
  ): MessageReceipt {
    return { accepted: true, receivedAt: new Date().toISOString() };
  }

  /**
   * 默认签名档 GET 示例，演示空请求体的摘要与签名。
   * Default signed-tier GET example demonstrating the empty-body digest and signature.
   * @returns 示例目录。/ Example catalog.
   */
  @Get('catalog')
  @SignedChannel()
  @Header('Cache-Control', 'no-store')
  catalog(): { items: string[] } {
    return { items: ['demo-item'] };
  }
}
