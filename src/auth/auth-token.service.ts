import { Injectable, UnauthorizedException } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { AppConfigService } from '../config/app-config.service';
import { durationToSeconds } from '../common/duration';

export interface UserClaims {
  sub: string; // canonical access public key
  role: 'user';
  userspaceId?: string;
  scopes: string[];
}

export interface AdminClaims {
  sub: string; // canonical admin public key
  role: 'admin';
}

@Injectable()
export class AuthTokenService {
  readonly ttlSeconds: number;
  readonly userTtlSeconds: number;

  constructor(
    private readonly jwt: JwtService,
    config: AppConfigService,
  ) {
    this.ttlSeconds = durationToSeconds(config.config.security.jwt_expires_in);
    this.userTtlSeconds = durationToSeconds(config.config.security.user_session_ttl);
  }

  issueAdminToken(publicKey: string): Promise<string> {
    return this.jwt.signAsync({ sub: publicKey, role: 'admin' } satisfies AdminClaims);
  }

  issueUserToken(claims: Omit<UserClaims, 'role'>): Promise<string> {
    return this.jwt.signAsync({ ...claims, role: 'user' } satisfies UserClaims, { expiresIn: this.userTtlSeconds });
  }

  async verifyUserToken(token: string): Promise<UserClaims> {
    try {
      const claims = await this.jwt.verifyAsync<UserClaims>(token, { algorithms: ['HS256'] });
      if (claims.role !== 'user' || !Array.isArray(claims.scopes)) throw new Error('not a user token');
      return claims;
    } catch {
      throw new UnauthorizedException('Invalid or expired session');
    }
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
