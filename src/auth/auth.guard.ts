import { CanActivate, ExecutionContext, ForbiddenException, Injectable, UnauthorizedException } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { AdminWhitelistService } from './admin-whitelist.service';
import { ApiKeysService } from './api-keys.service';
import { AUTH_MODE, GLOBAL_API_KEY_PREFIX, WALLET_API_KEY_PREFIX, type AuthedRequest, type AuthMode } from './auth.decorators';
import { AuthTokenService } from './auth-token.service';
import { WalletApiKeysService } from './wallet-api-keys.service';

export const ADMIN_COOKIE = 'admin_session';

/** Global guard: resolves the caller (admin JWT, global API key or wallet API key) and enforces the route's AuthMode. */
@Injectable()
export class AuthGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly tokens: AuthTokenService,
    private readonly apiKeys: ApiKeysService,
    private readonly walletKeys: WalletApiKeysService,
    private readonly whitelist: AdminWhitelistService,
  ) {}

  async canActivate(ctx: ExecutionContext): Promise<boolean> {
    const mode = this.reflector.getAllAndOverride<AuthMode>(AUTH_MODE, [ctx.getHandler(), ctx.getClass()]) ?? 'admin';
    if (mode === 'public') return true;

    const req = ctx.switchToHttp().getRequest<AuthedRequest>();
    const bearer = this.bearer(req);
    const apiKeyHeader = typeof req.headers['x-api-key'] === 'string' ? req.headers['x-api-key'] : undefined;
    const isApiKey = (v?: string) => !!v && (v.startsWith(GLOBAL_API_KEY_PREFIX) || v.startsWith(WALLET_API_KEY_PREFIX));
    const apiKey = apiKeyHeader ?? (isApiKey(bearer) ? bearer : undefined);

    // Wallet routes: the wallet API key only.
    if (mode === 'wallet') {
      if (!apiKey?.startsWith(WALLET_API_KEY_PREFIX)) throw new UnauthorizedException('A wallet API key is required');
      const walletId = await this.walletKeys.authenticate(apiKey);
      if (!walletId) throw new UnauthorizedException('Invalid wallet API key');
      req.principal = { type: 'wallet', walletId };
      return true;
    }

    // 1. Administrator JWT (Authorization: Bearer <jwt> or session cookie).
    const jwtCandidate = bearer && !isApiKey(bearer) ? bearer : (req.cookies?.[ADMIN_COOKIE] as string | undefined);
    if (jwtCandidate) {
      try {
        const claims = await this.tokens.verifyAdminToken(jwtCandidate);
        const publicKey = this.whitelist.resolve(claims.sub);
        if (!publicKey) throw new UnauthorizedException('Invalid or expired session');
        req.principal = { type: 'admin', publicKey };
        return true;
      } catch (e) {
        if (mode !== 'manage' || !apiKey) throw e;
        // 'manage': fall through to API key evaluation.
      }
    }

    // 2. Global API key: wallet management only. Wallet API keys never reach these routes.
    if (apiKey) {
      if (apiKey.startsWith(WALLET_API_KEY_PREFIX)) throw new ForbiddenException('A wallet API key cannot access this resource');
      const id = await this.apiKeys.authenticate(apiKey);
      if (!id) throw new UnauthorizedException('Invalid API key');
      if (mode === 'admin') throw new ForbiddenException('API keys cannot access this resource');
      req.principal = { type: 'api-key', id };
      return true;
    }

    throw new UnauthorizedException('Authentication required');
  }

  private bearer(req: AuthedRequest): string | undefined {
    const h = req.headers.authorization;
    return h?.startsWith('Bearer ') ? h.slice(7).trim() : undefined;
  }
}
