import { z } from 'zod';
import {
  SECURE_CHANNEL_MESSAGE_METHOD,
  SECURE_CHANNEL_MESSAGE_PATH,
} from './secure-channel.types.js';

export const nonceSchema = z.base64url().length(43);

export const challengeRecordSchema = z
  .object({
    kid: z.string().min(1),
    audience: z.string().min(1),
    method: z.literal(SECURE_CHANNEL_MESSAGE_METHOD),
    path: z.literal(SECURE_CHANNEL_MESSAGE_PATH),
    issuedAt: z.number().int().nonnegative(),
    expiresAt: z.number().int().positive(),
  })
  .strict();

export const messagePayloadSchema = z
  .object({ message: z.string().min(1).max(4_096) })
  .strict();

export const publicJwkSchema = z
  .object({
    kty: z.literal('EC'),
    crv: z.literal('P-256'),
    x: z.base64url(),
    y: z.base64url(),
    alg: z.literal('ECDH-ES').optional(),
    use: z.literal('enc').optional(),
  })
  .strict();

export const serverPublicJwkSchema = publicJwkSchema.extend({
  kid: z.string().min(1),
  alg: z.literal('ECDH-ES'),
  use: z.literal('enc'),
});

export const jwksSchema = z
  .object({ keys: z.array(serverPublicJwkSchema).min(1).max(4) })
  .strict();

export const challengeResponseSchema = z
  .object({
    nonce: nonceSchema,
    expiresAt: z.number().int().positive(),
    kid: z.string().min(1),
    audience: z.string().min(1),
    alg: z.literal('ECDH-ES'),
    enc: z.literal('A256GCM'),
  })
  .strict();

export const flattenedJweSchema = z
  .object({
    protected: z.base64url().min(1),
    encrypted_key: z.base64url().optional(),
    iv: z.base64url(),
    ciphertext: z.base64url(),
    tag: z.base64url(),
    aad: z.base64url().optional(),
  })
  .strict();

export const secureEnvelopeSchema = z
  .object({
    nonce: nonceSchema,
    requestId: z.base64url().length(22),
    responseKey: publicJwkSchema,
    jwe: flattenedJweSchema,
  })
  .strict();

export type SecureRequestEnvelope = z.infer<typeof secureEnvelopeSchema>;

export const messageReceiptSchema = z
  .object({ accepted: z.literal(true), receivedAt: z.iso.datetime() })
  .strict();
