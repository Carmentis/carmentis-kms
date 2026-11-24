import { CanActivate, ExecutionContext, ForbiddenException, Injectable } from '@nestjs/common';
import type { Request } from 'express';
import { ADMIN_COOKIE } from '../auth/auth.guard';

/**
 * Minimal CSRF protection for the only ambient credential: the admin session cookie. A state-changing
 * request carrying that cookie and an Origin header must come from the server's own host.
 *
 * Every other request may come from any origin (CORS is open, see cors.ts): it authenticates with what it
 * sends explicitly (signed request, wallet API key, Bearer token, x-api-key), which a third-party page
 * cannot obtain from the browser.
 */
@Injectable()
export class SameOriginGuard implements CanActivate {
  canActivate(ctx: ExecutionContext): boolean {
    const req = ctx.switchToHttp().getRequest<Request>();
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return true;
    if (!req.cookies?.[ADMIN_COOKIE]) return true;
    const origin = req.headers.origin;
    if (!origin) return true;
    try {
      if (new URL(origin).host === req.headers.host) return true;
    } catch {
      /* Invalid or "null" Origin: refused below */
    }
    throw new ForbiddenException('Origin not allowed');
  }
}
