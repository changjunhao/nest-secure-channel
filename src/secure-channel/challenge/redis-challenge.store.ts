import { createHash } from 'node:crypto';
import { Injectable } from '@nestjs/common';
import { RedisService } from '../../redis/redis.service.js';
import { challengeRecordSchema } from '../secure-channel.schemas.js';
import { ChallengeRecord, StoredChallenge } from '../secure-channel.types.js';
import { ChallengeStore } from './challenge.store.js';

const consumeScript = `
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
`;

@Injectable()
export class RedisChallengeStore implements ChallengeStore {
  constructor(private readonly redis: RedisService) {}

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

  async consume(challenge: StoredChallenge): Promise<boolean> {
    const result = await this.redis.execute(() =>
      this.redis.getClient().eval(consumeScript, {
        keys: [challenge.key],
        arguments: [challenge.raw],
      }),
    );
    return Number(result) === 1;
  }

  private keyFor(nonce: string): string {
    const digest = createHash('sha256').update(nonce).digest('base64url');
    return `secure-channel:challenge:${digest}`;
  }
}
