import { Injectable, OnModuleInit } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  calculateJwkThumbprint,
  CryptoKey,
  importJWK,
  JWK,
  JSONWebKeySet,
} from 'jose';
import { z } from 'zod';
import { Environment } from '../../config/environment.js';

const privateKeySchema = z
  .object({
    kty: z.literal('EC'),
    crv: z.literal('P-256'),
    x: z.base64url(),
    y: z.base64url(),
    d: z.base64url(),
    kid: z.string().min(1).optional(),
    alg: z.literal('ECDH-ES').optional(),
    use: z.literal('enc').optional(),
  })
  .strict();

interface KeyEntry {
  privateKey: CryptoKey;
  publicJwk: JWK;
}

@Injectable()
export class KeyProviderService implements OnModuleInit {
  private readonly entries = new Map<string, KeyEntry>();
  private activeKid = '';

  constructor(private readonly config: ConfigService<Environment, true>) {}

  async onModuleInit(): Promise<void> {
    let input: unknown;
    try {
      input = JSON.parse(
        this.config.getOrThrow('SECURE_CHANNEL_PRIVATE_KEYS_JSON'),
      );
    } catch {
      throw new Error('SECURE_CHANNEL_PRIVATE_KEYS_JSON must be valid JSON');
    }

    const keys = z.array(privateKeySchema).min(1).max(4).parse(input);
    for (const jwk of keys) {
      const kid = await calculateJwkThumbprint(jwk, 'sha256');
      if ((jwk.kid && jwk.kid !== kid) || this.entries.has(kid)) {
        throw new Error('Secure channel key IDs are invalid or duplicated');
      }

      const completeJwk = {
        ...jwk,
        kid,
        alg: 'ECDH-ES',
        use: 'enc',
      } as const;
      const privateKey = await importJWK(completeJwk, 'ECDH-ES', {
        extractable: false,
      });
      const publicJwk: JWK = {
        kty: completeJwk.kty,
        crv: completeJwk.crv,
        x: completeJwk.x,
        y: completeJwk.y,
        kid,
        alg: 'ECDH-ES',
        use: 'enc',
      };
      this.entries.set(kid, { privateKey, publicJwk });
    }

    const configuredActiveKid = this.config.getOrThrow(
      'SECURE_CHANNEL_ACTIVE_KID',
    );
    if (!this.entries.has(configuredActiveKid)) {
      throw new Error('SECURE_CHANNEL_ACTIVE_KID does not match a private key');
    }
    this.activeKid = configuredActiveKid;
  }

  getActiveKid(): string {
    return this.activeKid;
  }

  getPrivateKey(kid: string): CryptoKey {
    const entry = this.entries.get(kid);
    if (!entry) {
      throw new Error('Unknown secure channel key');
    }
    return entry.privateKey;
  }

  getJwks(): JSONWebKeySet {
    return {
      keys: [...this.entries.values()].map(({ publicJwk }) => ({
        ...publicJwk,
      })),
    };
  }
}
