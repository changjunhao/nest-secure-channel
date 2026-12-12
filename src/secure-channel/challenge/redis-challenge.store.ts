/*
 * 用途：用 Redis 保存带 TTL 的 challenge，并通过 Lua 原子比较删除实现跨实例一次性消费。
 * Purpose: Store expiring challenges in Redis and implement cross-instance single-use consumption with atomic Lua compare-and-delete.
 * 运行位置：NestJS 服务端，所有应用实例必须共享同一 Redis 状态。
 * Runtime: The NestJS server; all application instances must share the same Redis state.
 */
import { createHash } from 'node:crypto';
import { Injectable } from '@nestjs/common';
import { RedisService } from '../../redis/redis.service.js';
import { challengeRecordSchema } from '../secure-channel.schemas.js';
import { ChallengeRecord, StoredChallenge } from '../secure-channel.types.js';
import { ChallengeStore } from './challenge.store.js';

/**
 * 只有 Redis 当前值仍等于先前读取的完整原始字符串时才删除。GET 与 DEL 在同一 Lua 调用中原子执行。
 * Delete only when Redis still holds the exact raw string previously read. GET and DEL execute atomically in one Lua invocation.
 * 返回 1 表示本次消费成功，0 表示记录不存在或已变化；说明放在脚本外以保持脚本内容不变。
 * Result 1 means this consumption succeeded; 0 means absent or changed. Documentation stays outside the script to preserve its contents.
 */
const consumeScript = `
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
`;

/**
 * ChallengeStore 的 Redis 实现，负责序列化边界和原子操作，不处理 JWE。
 * Redis implementation of ChallengeStore, responsible for serialization and atomic operations rather than JWE handling.
 */
@Injectable()
export class RedisChallengeStore implements ChallengeStore {
  /** @param redis 共享连接及统一故障转换服务。/ Shared connection and uniform failure-conversion service. */
  constructor(private readonly redis: RedisService) {}

  /**
   * 使用 SET NX PX 原子创建唯一记录：NX 防止覆盖已有 nonce，PX 设置毫秒 TTL。
   * Atomically create a unique record with SET NX PX: NX prevents overwriting an existing nonce and PX sets the TTL in milliseconds.
   * @param nonce 未写入 Redis key 原文的一次性随机数。/ Single-use random value whose plaintext is not written into the Redis key.
   * @param record 要序列化为 JSON 的上下文记录。/ Context record serialized as JSON.
   * @param ttlMs 记录有效期，单位毫秒。/ Record time to live in milliseconds.
   * @returns Redis 创建成功为 true，键已存在为 false。/ True when Redis creates the record; false when the key already exists.
   */
  async create(
    nonce: string,
    record: ChallengeRecord,
    ttlMs: number,
  ): Promise<boolean> {
    const result = await this.redis.execute(() =>
      this.redis.getClient().set(this.keyFor(nonce), JSON.stringify(record), {
        NX: true,
        PX: ttlMs,
      }),
    );
    return result === 'OK';
  }

  /**
   * 读取并解析记录，同时保留 key 和原始 JSON 供 consume 精确比较。
   * Read and parse a record while preserving its key and raw JSON for exact comparison by consume.
   * @param nonce 客户端提交的随机数。/ Random value supplied by the client.
   * @returns 校验后的记录；不存在、JSON 损坏或 Schema 不符时为 null。/ Validated record, or null when absent, malformed, or schema-incompatible.
   */
  async find(nonce: string): Promise<StoredChallenge | null> {
    const key = this.keyFor(nonce);
    const raw = await this.redis.execute(() => this.redis.getClient().get(key));
    if (raw === null) {
      return null;
    }

    try {
      const record = challengeRecordSchema.parse(JSON.parse(raw));
      return { key, raw, record };
    } catch {
      return null;
    }
  }

  /**
   * 执行原子 compare-and-delete，避免两个实例在各自 GET 后都误以为可以消费。
   * Perform atomic compare-and-delete so two instances cannot both consume after independent GET operations.
   * @param challenge 先前读取的 key、原始值和解析记录。/ Previously read key, raw value, and parsed record.
   * @returns 本次删除成功为 true，否则为 false。/ True only when this invocation deletes the record.
   */
  async consume(challenge: StoredChallenge): Promise<boolean> {
    const result = await this.redis.execute(() =>
      this.redis.getClient().eval(consumeScript, {
        keys: [challenge.key],
        arguments: [challenge.raw],
      }),
    );
    return Number(result) === 1;
  }

  /**
   * 对 nonce 做 SHA-256 后生成 Base64URL Redis key，避免把原始随机值直接写入键名；哈希不等于加密。
   * Hash the nonce with SHA-256 to build a Base64URL Redis key, avoiding the raw random value in key names; hashing is not encryption.
   * @param nonce 原始 challenge 随机数。/ Raw challenge random value.
   * @returns 带命名空间的 Redis key。/ Namespaced Redis key.
   */
  private keyFor(nonce: string): string {
    const digest = createHash('sha256').update(nonce).digest('base64url');
    return `secure-channel:challenge:${digest}`;
  }
}
