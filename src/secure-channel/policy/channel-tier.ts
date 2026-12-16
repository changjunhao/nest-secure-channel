/*
 * 用途：定义分档元数据键与默认档位，供装饰器和 ChannelSecurityGuard 共享且避免循环依赖。
 * Purpose: Define the tier metadata key and default tier shared by decorators and ChannelSecurityGuard without creating a circular dependency.
 * 运行位置：NestJS 服务端路由元数据读取阶段。
 * Runtime: NestJS server route metadata reading.
 */
import type { ChannelTier } from '../secure-channel.types.js';

/** 路由/方法上的档位元数据键。/ Metadata key for the channel tier on classes and handlers. */
export const CHANNEL_TIER_METADATA = 'nest-secure-channel:channel-tier';

/** 未声明档位时按默认签名档处理（fail-closed）。/ Default to the signed tier when no tier is declared (fail-closed). */
export const DEFAULT_CHANNEL_TIER: ChannelTier = 'signed';
