/*
 * 用途：定义一次性 nonce 消费存储的窄接口和依赖注入 token。
 * Purpose: Define the narrow interface and dependency-injection token for single-use nonce consumption storage.
 * 运行位置：安全通道重放保护服务对存储的依赖契约。
 * Runtime: Storage contract depended on by the secure-channel replay protection service.
 */

/**
 * 一次性 nonce 存储：同一 key 在 TTL 内只有第一次写入成功者获得 true。
 * Single-use nonce store: only the first writer of a key within its TTL receives true.
 */
export interface NonceStore {
  /**
   * 原子占用 key；已存在时返回 false。
   * Atomically claim a key; returns false when the key already exists.
   * @param key 已按命名空间和摘要构造的 Redis key。/ Redis key already namespaced and hashed.
   * @param ttlMs 过期时间，单位毫秒。/ Expiry in milliseconds.
   * @returns 首次占用为 true，重复或已过期后重建为 false。/ True for the first claim; false for a duplicate.
   */
  consumeOnce(key: string, ttlMs: number): Promise<boolean>;
}

/** 依赖注入 token，避免服务直接依赖具体 Redis 实现。/ DI token so callers do not depend on the concrete Redis implementation. */
export const NONCE_STORE = Symbol('NONCE_STORE');
