import { CanActivate, ExecutionContext, ForbiddenException, Injectable, UnauthorizedException } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { ApiKeysService } from './api-keys.service';
import { AUTH_MODE, type AuthedRequest, type AuthMode } from './auth.decorators';
import { AuthTokenService } from './auth-token.service';

export const ADMIN_COOKIE = 'admin_session';

/** Global guard: resolves the caller (admin JWT or API key) and enforces the route's AuthMode. */
@Injectable()
export class AuthGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly tokens: AuthTokenService,
    private readonly apiKeys: ApiKeysService,
  ) {}

  async canActivate(ctx: ExecutionContext): Promise<boolean> {
    const mode = this.reflector.getAllAndOverride<AuthMode>(AUTH_MODE, [ctx.getHandler(), ctx.getClass()]) ?? 'admin';
    if (mode === 'public') return true;

    const req = ctx.switchToHttp().getRequest<AuthedRequest>();
    const bearer = this.bearer(req);
    const apiKeyHeader = req.headers['x-api-key'];
    const cookie = req.cookies?.[ADMIN_COOKIE] as string | undefined;

    // 1. Administrator JWT (Authorization: Bearer <jwt> or session cookie).
    const jwtCandidate = bearer && !bearer.startsWith('jwks_') ? bearer : cookie;
    if (jwtCandidate) {
      try {
        const claims = await this.tokens.verifyAdminToken(jwtCandidate);
        req.principal = { type: 'admin', publicKey: claims.sub };
        return true;
      } catch (e) {
        // Not an administrator token: a userspace session token is accepted only on 'optional' routes,
        // which then authorize it themselves (userspace + scope).
        if (jwtCandidate === bearer && mode === 'optional') {
          try {
            const u = await this.tokens.verifyUserToken(jwtCandidate);
            req.principal = { type: 'user', publicKey: u.sub, userspaceId: u.userspaceId, scopes: u.scopes };
            return true;
          } catch {
            /* fall through */
          }
        }
        if (mode !== 'optional' && mode !== 'manage') throw e;
        // 'manage'/'optional': fall through to API key evaluation.
      }
    }

    // 2. API key: userspace management only.
    const apiKey = typeof apiKeyHeader === 'string' ? apiKeyHeader : bearer?.startsWith('jwks_') ? bearer : undefined;
    if (apiKey) {
      const id = await this.apiKeys.authenticate(apiKey);
      if (!id) throw new UnauthorizedException('Invalid API key');
      if (mode === 'admin') throw new ForbiddenException('API keys cannot access this resource');
      req.principal = { type: 'api-key', id };
      return true;
    }

    if (mode === 'optional') return true;
    throw new UnauthorizedException('Authentication required');
  }

  private bearer(req: AuthedRequest): string | undefined {
    const h = req.headers.authorization;
    return h?.startsWith('Bearer ') ? h.slice(7).trim() : undefined;
  }
}
