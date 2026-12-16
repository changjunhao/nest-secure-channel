/*
 * 用途：把服务端时间窗推导出的 nonce TTL、命名空间哈希 key 和一次性消费组合为防重放服务。
 * Purpose: Combine the nonce TTL derived from the timestamp window, namespaced hashed key, and single-use consumption into a replay protection service.
 * 运行位置：NestJS 服务端 ChannelSecurityGuard 内，验签（与解密）通过之后、业务处理之前。
 * Runtime: Inside the NestJS ChannelSecurityGuard, after signature verification and decryption, before business handling.
 */
import { Inject, Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createHash } from 'node:crypto';
import { Environment } from '../../config/environment.js';
import { signatureInvalid } from '../secure-channel.errors.js';
import { NONCE_STORE } from './nonce.store.js';
import type { NonceStore } from './nonce.store.js';

/**
 * 防重放服务。nonce TTL 固定为时间戳容差的两倍，覆盖请求从最早可接受到失去新鲜度的整个窗口。
 * Replay protection service. The nonce TTL is fixed at twice the timestamp tolerance, covering the whole window in which a request remains fresh.
 */
@Injectable()
export class ReplayProtectionService {
  /** nonce 在 Redis 中的保留时长，单位毫秒。/ Retention duration of a nonce in Redis, in milliseconds. */
  readonly ttlMs: number;
  private readonly audience: string;

  /**
   * @param store Redis 一次性 nonce 存储。/ Single-use nonce storage.
   * @param config 提供 audience 与时间戳容差的配置。/ Configuration supplying audience and timestamp tolerance.
   */
  constructor(
    @Inject(NONCE_STORE) private readonly store: NonceStore,
    config: ConfigService<Environment, true>,
  ) {
    this.audience = config.getOrThrow('SECURE_CHANNEL_AUDIENCE');
    this.ttlMs = 2 * config.getOrThrow('SECURE_CHANNEL_TIMESTAMP_TOLERANCE_MS');
  }

  /**
   * 把 nonce 哈希后与 audience 组成 Redis key，避免把原始随机值写入键名。
   * Hash the nonce and combine it with the audience to form the Redis key, avoiding raw random values in key names.
   * @param nonce 客户端提供的一次性随机数。/ Single-use random value supplied by the client.
   * @returns 带命名空间的 Redis key。/ Namespaced Redis key.
   */
  nonceKey(nonce: string): string {
    const digest = createHash('sha256').update(nonce).digest('base64url');
    return `secure-channel:nonce:${this.audience}:${digest}`;
  }

  /**
   * 消费 nonce；已被使用则抛出统一签名失败错误，Redis 故障由存储层转为 503。
   * Consume a nonce; an already-used nonce throws the unified signature failure, and Redis failures are converted to 503 by the store.
   * @param nonce 已通过验签的请求携带的 nonce。/ Nonce carried by a request that already passed signature verification.
   * @returns 成功首次占用后完成。/ Completes after the first claim succeeds.
   * @throws 重复 nonce 时抛出 401 SIGNATURE_INVALID。/ Throws 401 SIGNATURE_INVALID for a duplicate nonce.
   */
  async consume(nonce: string): Promise<void> {
    const accepted = await this.store.consumeOnce(
      this.nonceKey(nonce),
      this.ttlMs,
    );
    if (!accepted) {
      throw signatureInvalid();
    }
  }
}
