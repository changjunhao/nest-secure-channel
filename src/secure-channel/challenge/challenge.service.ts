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

@Injectable()
export class ChallengeService {
  constructor(
    @Inject(CHALLENGE_STORE) private readonly store: ChallengeStore,
    private readonly config: ConfigService<Environment, true>,
    private readonly keys: KeyProviderService,
  ) {}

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

  async consume(challenge: StoredChallenge): Promise<void> {
    if (!(await this.store.consume(challenge))) {
      throw invalidChallenge();
    }
  }
}
