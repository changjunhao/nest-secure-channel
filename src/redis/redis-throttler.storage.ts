import { Injectable } from '@nestjs/common';
import { ThrottlerStorage } from '@nestjs/throttler';
import { RedisService } from './redis.service.js';

const incrementScript = `
local blocked = redis.call('PTTL', KEYS[2])
if blocked > 0 then
  local current = tonumber(redis.call('GET', KEYS[1]) or '0')
  local remaining = redis.call('PTTL', KEYS[1])
  if remaining < 0 then remaining = 0 end
  return {current, remaining, 1, blocked}
end
local hits = redis.call('INCR', KEYS[1])
if hits == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
local remaining = redis.call('PTTL', KEYS[1])
if hits > tonumber(ARGV[2]) then
  local block = tonumber(ARGV[3])
  if block <= 0 then block = tonumber(ARGV[1]) end
  redis.call('SET', KEYS[2], '1', 'PX', block)
  return {hits, remaining, 1, block}
end
return {hits, remaining, 0, 0}
`;

@Injectable()
export class RedisThrottlerStorage implements ThrottlerStorage {
  constructor(private readonly redis: RedisService) {}

  async increment(
    key: string,
    ttl: number,
    limit: number,
    blockDuration: number,
    throttlerName: string,
  ) {
    const hitKey = `secure-channel:throttle:${throttlerName}:${key}`;
    const result = await this.redis.execute(() =>
      this.redis.getClient().eval(incrementScript, {
        keys: [hitKey, `${hitKey}:block`],
        arguments: [String(ttl), String(limit), String(blockDuration)],
      }),
    );
    const [totalHits, timeToExpire, blocked, timeToBlockExpire] =
      result as number[];

    return {
      totalHits: Number(totalHits),
      timeToExpire: Number(timeToExpire),
      isBlocked: Number(blocked) === 1,
      timeToBlockExpire: Number(timeToBlockExpire),
    };
  }
}
