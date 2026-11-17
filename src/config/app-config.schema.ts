import { z } from 'zod';

/** Schema of config.toml. Secrets are never inline: only `*_file` references are accepted. */
export const configSchema = z.object({
  server: z
    .object({
      host: z.string().default('127.0.0.1'),
      port: z.number().int().min(1).max(65535).default(3000),
      trust_proxy: z.boolean().default(false),
    })
    .prefault({}),
  database: z
    .discriminatedUnion('type', [
    z.object({
      type: z.literal('sqlite'),
      sqlite: z.object({ path: z.string().default('data/jwk-server.sqlite') }).prefault({}),
    }),
    z.object({
      type: z.literal('postgres'),
      postgres: z.object({
        host: z.string().default('localhost'),
        port: z.number().int().default(5432),
        database: z.string(),
        username: z.string(),
        password_file: z.string(),
        ssl: z.boolean().default(false),
      }),
    }),
    ])
    .prefault({ type: 'sqlite' }),
  security: z
    .object({
      /** File containing the 32-byte database encryption key, hex encoded. */
      encryption_key_file: z.string().default('secrets/db-encryption-key.txt'),
      /** File containing the JWT signing secret. */
      jwt_secret_file: z.string().default('secrets/jwt-secret.txt'),
      /** Generate the two secret files above when they do not exist. Set to false in production to fail fast instead. */
      generate_missing_secrets: z.boolean().default(true),
      jwt_expires_in: z.string().default('1h'),
      /** Lifetime of the JWT a userspace user obtains after signing a challenge (e.g. "20m"). Keep it short. */
      user_session_ttl: z
        .string()
        .default('20m')
        .refine((v) => /^\d+\s*[smh]?$/.test(v.trim()), 'must look like "90", "30s", "20m" or "1h"'),
      challenge_ttl_seconds: z.number().int().min(10).max(600).default(120),
    })
    .prefault({}),
  admin: z
    .object({
      /** Whitelist of admin public keys, in the @cmts-dev/carmentis-sdk-core string encoding. */
      public_keys: z.array(z.string().min(1)).default([]),
      desk_relay_url: z.string().url().default('https://relay.testnet.carmentis.io'),
    })
    .prefault({}),
  plugins: z
    .object({
      dir: z.string().default('plugins'),
      catalog_dir: z.string().default('catalog'),
      timeout_ms: z.number().int().min(100).default(15_000),
      max_upload_bytes: z.number().int().min(1024).default(10 * 1024 * 1024),
    })
      .prefault({}),
  userspaces: z
    .object({
      /** Initial value only: administrators can toggle it at runtime (persisted in the database). */
      public_creation_enabled: z.boolean().default(false),
    })
    .prefault({}),
  throttle: z
    .object({
      ttl_ms: z.number().int().min(1000).default(60_000),
      limit: z.number().int().min(1).default(300),
      /** Stricter limit on unauthenticated endpoints (login, public userspace creation). */
      public_limit: z.number().int().min(1).default(10),
    })
    .prefault({}),
});

export type AppConfig = z.infer<typeof configSchema>;
