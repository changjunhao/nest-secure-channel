/*
 * 用途：定义 challenge 存储接口及其依赖注入 token，让业务服务不依赖具体 Redis API。
 * Purpose: Define the challenge storage interface and dependency-injection token so business services do not depend on Redis APIs directly.
 * 运行位置：接口在编译期使用，Symbol token 在 NestJS 服务端运行时使用。
 * Runtime: The interface is compile-time only; the Symbol token is used by the NestJS server at runtime.
 */
import { ChallengeRecord, StoredChallenge } from '../secure-channel.types.js';

/** 用唯一 Symbol 而非字符串标识存储 Provider，避免依赖注入 token 冲突。/ Use a unique Symbol instead of a string to identify the storage provider and avoid injection-token collisions. */
export const CHALLENGE_STORE = Symbol('CHALLENGE_STORE');

/**
 * challenge 的创建、读取和原子消费契约。实现必须保证同一记录最多被一个并发请求成功消费。
 * Contract for creating, reading, and atomically consuming challenges. Implementations must allow at most one concurrent request to consume a record successfully.
 */
export interface ChallengeStore {
  /**
   * 仅当 nonce 尚不存在时创建带有效期的记录。
   * Create an expiring record only when the nonce does not already exist.
   * @param nonce 一次性随机数。/ Single-use random value.
   * @param record 与请求上下文绑定的记录。/ Record bound to the request context.
   * @param ttlMs 有效期，单位毫秒。/ Time to live in milliseconds.
   * @returns 创建成功为 true，发生碰撞为 false。/ True on creation; false on a collision.
   */
  create(
    nonce: string,
    record: ChallengeRecord,
    ttlMs: number,
  ): Promise<boolean>;
  /**
   * 按 nonce 读取记录并保留原始值供后续原子比较。
   * Read a record by nonce and preserve its raw value for later atomic comparison.
   * @param nonce 客户端提交的随机数。/ Random value supplied by the client.
   * @returns 有效存储记录；不存在或内容损坏时为 null。/ The stored record, or null when absent or malformed.
   */
  find(nonce: string): Promise<StoredChallenge | null>;
  /**
   * 仅当记录仍等于先前读取的原始值时删除它。
   * Delete the record only if it still equals the previously read raw value.
   * @param challenge 先前通过 find 获取的记录。/ Record previously obtained through find.
   * @returns 本次调用成功删除为 true，已被消费或发生变化为 false。/ True when this call deletes the record; false when already consumed or changed.
   */
  consume(challenge: StoredChallenge): Promise<boolean>;
}
