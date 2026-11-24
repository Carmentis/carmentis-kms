import { SetMetadata } from '@nestjs/common';

/**
 * Authentication required by a route:
 * - 'admin' (default): administrator JWT only
 * - 'manage': administrator JWT or global API key (`jwks_…`, wallet management)
 * - 'wallet': wallet API key (`wlt_…`) only; the route checks it belongs to the wallet in the path
 * - 'public': no credential (signed-request routes verify the admin-key signature themselves)
 */
export type AuthMode = 'admin' | 'manage' | 'wallet' | 'public';
export const AUTH_MODE = 'authMode';
export const Auth = (mode: AuthMode) => SetMetadata(AUTH_MODE, mode);

/** Applies the strict public rate limit (see [throttle].public_limit). */
export const PUBLIC_RATE_LIMIT = 'publicRateLimit';
export const PublicRateLimit = () => SetMetadata(PUBLIC_RATE_LIMIT, true);

export type Principal =
  | { type: 'admin'; publicKey: string }
  | { type: 'api-key'; id: string }
  | { type: 'wallet'; walletId: string };

export type AuthedRequest = import('express').Request & { principal?: Principal };

/** Prefixes telling the two kinds of API keys apart. */
export const GLOBAL_API_KEY_PREFIX = 'jwks_';
export const WALLET_API_KEY_PREFIX = 'wlt_';
