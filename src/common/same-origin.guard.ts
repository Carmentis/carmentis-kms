import { CanActivate, ExecutionContext, ForbiddenException, Injectable } from '@nestjs/common';
import type { Request } from 'express';

/**
 * Minimal CSRF protection: a state-changing request carrying an Origin header must come from the
 * server's own host. Browsers always send Origin on POST; non-browser clients (curl, scripts) do
 * not and are unaffected.
 */
@Injectable()
export class SameOriginGuard implements CanActivate {
  canActivate(ctx: ExecutionContext): boolean {
    const req = ctx.switchToHttp().getRequest<Request>();
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return true;
    const origin = req.headers.origin;
    if (!origin) return true;
    try {
      if (new URL(origin).host === req.headers.host) return true;
    } catch {
      /* Origin invalide ou "null" : refusé ci-dessous */
    }
    throw new ForbiddenException('Origin not allowed');
  }
}
