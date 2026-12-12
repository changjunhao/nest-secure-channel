/*
 * 用途：暴露 JWKS、challenge 和加密消息三个 HTTP 端点，并声明校验、限流、缓存和错误处理边界。
 * Purpose: Expose JWKS, challenge, and encrypted-message HTTP endpoints, declaring validation, throttling, caching, and error-handling boundaries.
 * 运行位置：NestJS 服务端请求生命周期：body parser → Guard → Schema 校验 → Controller → Service。
 * Runtime: NestJS request lifecycle: body parser → guards → schema validation → controller → service.
 * 阅读导航：消息编排见 secure-channel.service.ts；早于控制器的 body parser 错误不经过本控制器的 Filter。
 * Reading path: See secure-channel.service.ts for orchestration; body-parser errors raised before the controller do not pass through its filter.
 */
import {
  Body,
  Controller,
  Get,
  Header,
  HttpCode,
  Post,
  Req,
  UseFilters,
  UseGuards,
} from '@nestjs/common';
import { SkipThrottle, ThrottlerGuard } from '@nestjs/throttler';
import { NodeRequest } from '@nestjs/platform-node';
import { ChallengeService } from './challenge/challenge.service.js';
import { KeyProviderService } from './keys/key-provider.service.js';
import { secureEnvelopeSchema } from './secure-channel.schemas.js';
import type { SecureRequestEnvelope } from './secure-channel.schemas.js';
import { SecureChannelFilter } from './secure-channel.filter.js';
import { SecureChannelService } from './secure-channel.service.js';
import { SecureTransportGuard } from './secure-transport.guard.js';

/**
 * 路由入口。`@UseFilters` 转换端点异常，`@UseGuards` 在处理器前检查传输安全，构造器参数由 NestJS 注入。
 * HTTP route entry point. `@UseFilters` transforms endpoint exceptions, `@UseGuards` checks transport security before handlers, and NestJS injects constructor parameters.
 */
@Controller('/v1/secure-channel')
@UseFilters(SecureChannelFilter)
@UseGuards(SecureTransportGuard)
export class SecureChannelController {
  /**
   * @param keys 提供可公开 JWKS 的密钥服务。/ Key service supplying public JWKS.
   * @param challenges 签发一次性 challenge 的服务。/ Service issuing single-use challenges.
   * @param channel 编排认证、消费和加密响应的服务。/ Service orchestrating authentication, consumption, and encrypted responses.
   */
  constructor(
    private readonly keys: KeyProviderService,
    private readonly challenges: ChallengeService,
    private readonly channel: SecureChannelService,
  ) {}

  /**
   * 返回公共 JWKS；公钥可短暂缓存，私钥字段不会从这里发布。
   * Return public JWKS; public keys may be cached briefly, while private fields are never published here.
   * @returns 当前及历史服务端公钥集合。/ Set of current and previous server public keys.
   */
  @Get('keys')
  @Header('Cache-Control', 'public, max-age=60')
  getKeys() {
    return this.keys.getJwks();
  }

  /**
   * 签发新 challenge。该路由只使用 challenge 限流桶，响应禁止缓存。
   * Issue a new challenge. This route uses only the challenge throttler, and responses must not be cached.
   * @returns 绑定当前活动密钥和消息上下文的 challenge。/ Challenge bound to the active key and message context.
   */
  @Post('challenges')
  @HttpCode(200)
  @UseGuards(ThrottlerGuard)
  @SkipThrottle({ messages: true })
  @Header('Cache-Control', 'no-store')
  createChallenge() {
    return this.challenges.create();
  }

  /**
   * 接收外层 JSON 信封并返回加密回执。`@Body({ schema })` 在方法执行前进行 Zod 运行时校验。
   * Receive an outer JSON envelope and return an encrypted receipt. `@Body({ schema })` performs Zod runtime validation before the method executes.
   * @param body 已通过结构校验的请求信封；此时尚未通过 JWE 认证。/ Structurally valid request envelope that has not yet passed JWE authentication.
   * @param request 原始 Node 请求，用于检测查询字符串。/ Raw Node request used to detect a query string.
   * @returns 媒体类型为 application/jose+json 的 Flattened JWE。/ Flattened JWE with media type application/jose+json.
   */
  @Post('messages')
  @HttpCode(200)
  @UseGuards(ThrottlerGuard)
  @SkipThrottle({ challenge: true })
  @Header('Cache-Control', 'no-store')
  @Header('Content-Type', 'application/jose+json')
  exchange(
    @Body({ schema: secureEnvelopeSchema }) body: SecureRequestEnvelope,
    @Req() request: NodeRequest,
  ) {
    return this.channel.exchange(body, request.url?.includes('?') ?? false);
  }
}
