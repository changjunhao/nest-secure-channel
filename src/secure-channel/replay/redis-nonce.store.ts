/*
 * 用途：用 Redis SET NX PX 单条原子命令实现跨实例一次性 nonce 消费。
 * Purpose: Implement cross-instance single-use nonce consumption with the single atomic Redis SET NX PX command.
 * 运行位置：NestJS 服务端，所有应用实例共享同一 Redis。
 * Runtime: NestJS server; all application instances share the same Redis.
 */
import { Injectable } from '@nestjs/common';
import { RedisService } from '../../redis/redis.service.js';
import { NonceStore } from './nonce.store.js';

/**
 * NonceStore 的 Redis 实现。SET NX PX 本身保证只有第一个写入者成功，无需 Lua 比较删除。
 * Redis implementation of NonceStore. SET NX PX guarantees only the first writer succeeds, so no Lua compare-and-delete is needed.
 */
@Injectable()
export class RedisNonceStore implements NonceStore {
  /** @param redis 共享连接及统一 503 故障转换服务。/ Shared connection and uniform 503 failure-conversion service. */
  constructor(private readonly redis: RedisService) {}

  /**
   * 执行 SET key '1' NX PX ttlMs；故障经 RedisService.execute 统一转为 503。
   * Run SET key '1' NX PX ttlMs; failures are converted to 503 by RedisService.execute.
   * @param key 带命名空间和 nonce 摘要的 key。/ Key with namespace and nonce digest.
   * @param ttlMs 过期时间，单位毫秒。/ Expiry in milliseconds.
   * @returns Redis 返回 OK 时为 true。/ True when Redis returns OK.
   */
  async consumeOnce(key: string, ttlMs: number): Promise<boolean> {
    const result = await this.redis.execute(() =>
      this.redis.getClient().set(key, '1', { NX: true, PX: ttlMs }),
    );
    return result === 'OK';
  }
}
