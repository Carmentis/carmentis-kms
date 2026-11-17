import { SetMetadata } from '@nestjs/common';

/**
 * Authentication required by a route:
 * - 'admin' (default): administrator JWT only
 * - 'manage': administrator JWT or API key (userspace management)
 * - 'optional': credentials are checked if present, never required (route does its own authorization)
 * - 'public': no authentication
 */
export type AuthMode = 'admin' | 'manage' | 'optional' | 'public';
export const AUTH_MODE = 'authMode';
export const Auth = (mode: AuthMode) => SetMetadata(AUTH_MODE, mode);

/** Applies the strict public rate limit (see [throttle].public_limit). */
export const PUBLIC_RATE_LIMIT = 'publicRateLimit';
export const PublicRateLimit = () => SetMetadata(PUBLIC_RATE_LIMIT, true);

export type Principal =
  | { type: 'admin'; publicKey: string }
  | { type: 'api-key'; id: string }
  | { type: 'user'; publicKey: string; userspaceId?: string; scopes: string[] };

export type AuthedRequest = import('express').Request & { principal?: Principal };
