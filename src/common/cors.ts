import type { CorsOptions } from '@nestjs/common/interfaces/external/cors-options.interface';

/**
 * CORS open to any origin. Credentials (cookies) are not allowed cross-origin: callers from other origins
 * authenticate with what they send explicitly (signed request body, wallet API key, Bearer token, x-api-key).
 * The admin session cookie stays same-origin only (see SameOriginGuard).
 */
export const CORS_OPTIONS: CorsOptions = {
  origin: '*',
  credentials: false,
  methods: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'x-api-key'],
  maxAge: 86_400,
};
