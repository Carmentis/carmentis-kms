import { ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import type { ThrottlerModuleOptions } from '@nestjs/throttler';
import { PUBLIC_RATE_LIMIT } from '../auth/auth.decorators';
import type { AppConfigService } from '../config/app-config.service';

/**
 * Two named throttlers: "default" applies everywhere; "public" is stricter and only applies to routes
 * flagged with @PublicRateLimit() (admin login, challenges, public wallet creation, public keys).
 */
export function throttlerOptions(cfg: AppConfigService): ThrottlerModuleOptions {
  const reflector = new Reflector();
  const { ttl_ms, limit, public_limit } = cfg.config.throttle;
  return {
    throttlers: [
      { name: 'default', ttl: ttl_ms, limit },
      {
        name: 'public',
        ttl: ttl_ms,
        limit: public_limit,
        skipIf: (ctx: ExecutionContext) => !reflector.getAllAndOverride<boolean>(PUBLIC_RATE_LIMIT, [ctx.getHandler(), ctx.getClass()]),
      },
    ],
  };
}
