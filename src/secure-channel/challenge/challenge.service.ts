/*
 * 用途：签发绑定请求上下文的一次性 challenge，并在消息处理前校验和消费它以防止重放。
 * Purpose: Issue single-use challenges bound to request context, then validate and consume them before message processing to prevent replay.
 * 运行位置：NestJS 服务端 challenge 端点和安全消息交换阶段。
 * Runtime: The NestJS server challenge endpoint and secure-message exchange.
 * 阅读导航：存储契约见 challenge.store.ts，Redis 原子实现见 redis-challenge.store.ts。
 * Reading path: See challenge.store.ts for the storage contract and redis-challenge.store.ts for the atomic Redis implementation.
 */
import { randomBytes } from 'node:crypto';
import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Environment } from '../../config/environment.js';
import { KeyProviderService } from '../keys/key-provider.service.js';
import { invalidChallenge } from '../secure-channel.errors.js';
import { nonceSchema } from '../secure-channel.schemas.js';
import {
  ChallengeRecord,
  ChallengeResponse,
  SECURE_CHANNEL_MESSAGE_METHOD,
  SECURE_CHANNEL_MESSAGE_PATH,
  StoredChallenge,
} from '../secure-channel.types.js';
import { CHALLENGE_STORE } from './challenge.store.js';
import type { ChallengeStore } from './challenge.store.js';

/**
 * 编排 challenge 生命周期：签发 → 查找并校验上下文 → JWE 认证解密 → 原子消费或过期。
 * Orchestrate the challenge lifecycle: issue → find and validate context → authenticate/decrypt JWE → atomically consume or expire.
 * 防重放不等于长期业务幂等，也不保证业务副作用 exactly-once。/ Replay protection is not long-term business idempotency and does not guarantee exactly-once side effects.
 */
@Injectable()
export class ChallengeService {
  /**
   * @param store 保存并原子消费 challenge 的存储。/ Store that persists and atomically consumes challenges.
   * @param config 提供 TTL 和 audience 的配置服务。/ Configuration service supplying TTL and audience.
   * @param keys 提供当前活动 kid 的密钥服务。/ Key service supplying the current active kid.
   */
  constructor(
    @Inject(CHALLENGE_STORE) private readonly store: ChallengeStore,
    private readonly config: ConfigService<Environment, true>,
    private readonly keys: KeyProviderService,
  ) {}

  /**
   * 创建 256 位随机 nonce，并保存活动 kid、audience、固定方法/路径和到期时间。
   * Create a 256-bit random nonce and store the active kid, audience, fixed method/path, and expiry.
   * @returns 客户端构造加密请求所需的 challenge。/ Challenge needed by the client to construct an encrypted request.
   * @throws 极少数 nonce 碰撞连续达到重试上限或存储失败时抛出错误。/ Throws after repeated rare nonce collisions or when storage fails.
   */
  async create(): Promise<ChallengeResponse> {
    const ttl = this.config.getOrThrow('SECURE_CHANNEL_CHALLENGE_TTL_MS');
    const audience = this.config.getOrThrow('SECURE_CHANNEL_AUDIENCE');
    const kid = this.keys.getActiveKid();
    const issuedAt = Date.now();
    const record: ChallengeRecord = {
      kid,
      audience,
      method: SECURE_CHANNEL_MESSAGE_METHOD,
      path: SECURE_CHANNEL_MESSAGE_PATH,
      issuedAt,
      expiresAt: issuedAt + ttl,
    };

    // SET NX 返回冲突时换一个新 nonce；随机碰撞极罕见，有限重试避免异常存储导致死循环。
    // Generate a new nonce when SET NX reports a collision; collisions are extremely rare, and bounded retries avoid loops on abnormal storage.
    for (let attempt = 0; attempt < 5; attempt += 1) {
      const nonce = randomBytes(32).toString('base64url');
      if (await this.store.create(nonce, record, ttl)) {
        return {
          nonce,
          expiresAt: record.expiresAt,
          kid,
          audience,
          alg: 'ECDH-ES',
          enc: 'A256GCM',
        };
      }
    }

    throw new Error('Unable to allocate a unique challenge');
  }

  /**
   * 读取 challenge，并检查 nonce 结构、kid、audience、方法、路径和记录到期时间。
   * Read a challenge and check nonce shape, kid, audience, method, path, and record expiry.
   * 此方法只预检，不会消费记录；只有后续 JWE 认证成功后才允许消费。/ This method only prevalidates and does not consume; consumption is allowed only after subsequent JWE authentication succeeds.
   * @param nonce 外层信封中的随机数。/ Random value from the outer envelope.
   * @param kid 未认证头部中的候选 kid，必须与记录一致。/ Candidate kid from the unauthenticated header, which must match the record.
   * @returns 可供 JWE 解密和原子消费使用的完整记录。/ Complete record used for JWE decryption and atomic consumption.
   * @throws 任一检查失败时抛出统一 challenge 400 异常。/ Throws the uniform challenge 400 exception when any check fails.
   */
  async findValid(nonce: string, kid: string): Promise<StoredChallenge> {
    if (!nonceSchema.safeParse(nonce).success) {
      throw invalidChallenge();
    }

    const challenge = await this.store.find(nonce);
    if (
      !challenge ||
      challenge.record.kid !== kid ||
      challenge.record.audience !==
        this.config.getOrThrow('SECURE_CHANNEL_AUDIENCE') ||
      challenge.record.method !== SECURE_CHANNEL_MESSAGE_METHOD ||
      challenge.record.path !== SECURE_CHANNEL_MESSAGE_PATH ||
      challenge.record.expiresAt <= Date.now()
    ) {
      throw invalidChallenge();
    }

    return challenge;
  }

  /**
   * 原子删除先前读取的记录。并发请求中只有一个能成功，失败者不会进入业务处理。
   * Atomically delete the previously read record. Only one concurrent request succeeds; losers never enter business processing.
   * @param challenge 已经通过上下文及 JWE 认证的记录。/ Record that has passed context and JWE authentication.
   * @returns 删除成功后解决的 Promise。/ A Promise that resolves after successful deletion.
   * @throws 记录已消费、变化或过期时抛出统一 challenge 400 异常。/ Throws the uniform challenge 400 exception when the record was consumed, changed, or expired.
   */
  async consume(challenge: StoredChallenge): Promise<void> {
    if (!(await this.store.consume(challenge))) {
      throw invalidChallenge();
    }
  }
}
