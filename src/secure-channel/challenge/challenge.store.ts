import { ChallengeRecord, StoredChallenge } from '../secure-channel.types.js';

export const CHALLENGE_STORE = Symbol('CHALLENGE_STORE');

export interface ChallengeStore {
  create(
    nonce: string,
    record: ChallengeRecord,
    ttlMs: number,
  ): Promise<boolean>;
  find(nonce: string): Promise<StoredChallenge | null>;
  consume(challenge: StoredChallenge): Promise<boolean>;
}
