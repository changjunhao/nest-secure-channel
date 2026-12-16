/*
 * 用途：按安全顺序编排外层校验、challenge、JWE 认证解密、原子消费、业务处理和响应加密。
 * Purpose: Orchestrate outer validation, challenge handling, authenticated JWE decryption, atomic consumption, business processing, and response encryption in a safe order.
 * 运行位置：NestJS 服务端消息端点，位于 Controller 与密码学/存储服务之间。
 * Runtime: The NestJS message endpoint between the controller and cryptographic/storage services.
 */
import { Injectable } from '@nestjs/common';
import { FlattenedJWE } from 'jose';
import { BusinessExampleService } from '../examples/business-example.service.js';
import { ChallengeService } from './challenge/challenge.service.js';
import { JweCodecService } from './crypto/jwe-codec.service.js';
import { invalidEnvelope } from './secure-channel.errors.js';
import {
  secureEnvelopeSchema,
  SecureRequestEnvelope,
} from './secure-channel.schemas.js';
import { MessageReceipt } from './secure-channel.types.js';

/**
 * 安全消息交换的编排服务；具体密码学和 Redis 工作委托给注入的协作者。
 * Orchestration service for secure-message exchange; cryptographic and Redis work is delegated to injected collaborators.
 */
@Injectable()
export class SecureChannelService {
  /**
   * @param challenges 校验并原子消费一次性 challenge。/ Validate and atomically consume single-use challenges.
   * @param codec 认证解密请求并加密响应。/ Authenticate/decrypt requests and encrypt responses.
   * @param business 处理登录和订单示例的业务服务。/ Business service handling the login and order examples.
   */
  constructor(
    private readonly challenges: ChallengeService,
    private readonly codec: JweCodecService,
    private readonly business: BusinessExampleService,
  ) {}

  /**
   * 执行完整交换管线：
   * 1. 拒绝查询字符串，保持请求路径上下文固定；2. 校验外层结构；3. 读取候选 kid；4. 预检 challenge；
   * 5. 认证解密；6. 原子消费；7. 处理消息；8. 加密响应。
   * Execute the full exchange pipeline:
   * 1. Reject query strings to fix request-path context; 2. validate outer structure; 3. read candidate kid; 4. prevalidate challenge;
   * 5. authenticate/decrypt; 6. consume atomically; 7. process message; 8. encrypt response.
   * 无效密文不会消费 challenge；消费失败不会进入业务或返回成功，消费成功后也不会恢复。/ Invalid ciphertext does not consume a challenge; failed consumption prevents business processing and success responses, and successful consumption is not rolled back.
   * @param input 控制器传入的外层信封，服务会再次校验以保护自己的边界。/ Outer envelope from the controller, revalidated to protect this service boundary.
   * @param hasQueryString 原始 URL 是否含查询字符串。/ Whether the raw URL contains a query string.
   * @returns 与本次请求上下文绑定的加密回执。/ Encrypted receipt bound to this request context.
   */
  async exchange(
    input: SecureRequestEnvelope,
    hasQueryString: boolean,
  ): Promise<FlattenedJWE> {
    if (hasQueryString) {
      throw invalidEnvelope();
    }
    const parsed = secureEnvelopeSchema.safeParse(input);
    if (!parsed.success) {
      throw invalidEnvelope();
    }

    const envelope = parsed.data;
    const kid = this.codec.readRequestKeyId(envelope);
    const challenge = await this.challenges.findValid(envelope.nonce, kid);
    const request = await this.codec.decryptRequest(envelope, challenge);
    // 必须先确认密文和 AAD 已通过认证，再消费；消费必须先于任何业务副作用。
    // Consume only after ciphertext and AAD are authenticated, and always before any business side effect.
    await this.challenges.consume(challenge);
    const response =
      'message' in request.payload
        ? this.handleMessage()
        : this.business.handle(request.payload);
    return this.codec.encryptResponse(response, request);
  }

  /**
   * 示例业务处理点。真实应用替换此处时，必须保留“先原子消费、后业务处理”的顺序。
   * Sample business-processing point. Real applications replacing it must preserve atomic consumption before business processing.
   * @returns 表示消息已接受的回执及服务器接收时间。/ Receipt indicating acceptance and the server receipt time.
   */
  private handleMessage(): MessageReceipt {
    return { accepted: true, receivedAt: new Date().toISOString() };
  }
}
