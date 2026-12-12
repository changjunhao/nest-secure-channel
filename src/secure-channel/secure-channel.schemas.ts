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
