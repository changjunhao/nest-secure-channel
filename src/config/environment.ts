import { z } from 'zod';

const optionalString = (value: unknown) => (value === '' ? undefined : value);

export const environmentSchema = z.object({
  NODE_ENV: z
    .enum(['development', 'test', 'production'])
    .default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  REDIS_URL: z.url().default('redis://127.0.0.1:6379'),
  SECURE_CHANNEL_PRIVATE_KEYS_JSON: z.string().min(2),
  SECURE_CHANNEL_ACTIVE_KID: z.string().min(1),
  SECURE_CHANNEL_AUDIENCE: z.string().min(1).default('nest-secure-channel'),
  SECURE_CHANNEL_CHALLENGE_TTL_MS: z.coerce
    .number()
    .int()
    .min(1_000)
    .max(120_000)
    .default(60_000),
  SECURE_CHANNEL_MAX_PLAINTEXT_BYTES: z.coerce
    .number()
    .int()
    .min(1_024)
    .max(16_384)
    .default(16_384),
  SECURE_CHANNEL_BODY_LIMIT: z
    .string()
    .regex(/^\d+(?:kb|mb)$/)
    .default('64kb'),
  CHALLENGE_LIMIT: z.coerce.number().int().min(1).default(10),
  MESSAGE_LIMIT: z.coerce.number().int().min(1).default(20),
  RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1_000).default(60_000),
  TRUST_PROXY: z.preprocess(
    optionalString,
    z
      .string()
      .min(1)
      .refine((value) => !/^\d+$/.test(value), {
        message: 'Use proxy addresses or subnets, not a hop count',
      })
      .optional(),
  ),
});

export type Environment = z.infer<typeof environmentSchema>;
