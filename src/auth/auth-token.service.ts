import { Injectable, UnauthorizedException } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { AppConfigService } from '../config/app-config.service';
import { durationToSeconds } from '../common/duration';
import { keyFingerprint } from './admin-whitelist.service';

/** Only administrators get a JWT; wallets are used with their API key and administered by signed requests. */
export interface AdminClaims {
  sub: string; // SHA-256 fingerprint of the canonical admin public key (the key itself can be several KB: it would not fit in a cookie)
  role: 'admin';
}

@Injectable()
export class AuthTokenService {
  readonly ttlSeconds: number;

  constructor(
    private readonly jwt: JwtService,
    config: AppConfigService,
  ) {
    this.ttlSeconds = durationToSeconds(config.config.security.jwt_expires_in);
  }

  issueAdminToken(publicKey: string): Promise<string> {
    return this.jwt.signAsync({ sub: keyFingerprint(publicKey), role: 'admin' } satisfies AdminClaims);
  }

  async verifyAdminToken(token: string): Promise<AdminClaims> {
    try {
      const claims = await this.jwt.verifyAsync<AdminClaims>(token, { algorithms: ['HS256'] });
      if (claims.role !== 'admin') throw new Error('not an admin token');
      return claims;
    } catch {
      throw new UnauthorizedException('Invalid or expired session');
    }
  }
}
