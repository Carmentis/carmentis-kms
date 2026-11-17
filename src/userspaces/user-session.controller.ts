import { BadRequestException, Body, Controller, ForbiddenException, HttpCode, Post, UnauthorizedException } from '@nestjs/common';
import { Auth, PublicRateLimit } from '../auth/auth.decorators';
import { AuthTokenService } from '../auth/auth-token.service';
import { ChallengeService } from '../auth/challenge.service';
import { SignatureVerifierService } from '../auth/signature-verifier.service';
import { isUserScope, sessionScope } from '../auth/user-scopes';
import { SettingsService } from '../settings/settings.service';
import { UserChallengeDto, UserLoginDto } from './user-session.dto';
import { UserspacesService } from './userspaces.service';

/**
 * Userspace user authentication: the user asks for a challenge declaring the methods (scopes) the
 * session may use, signs it with an access key, and receives a short-lived JWT carrying those scopes.
 */
@Controller('api/auth/user')
@Auth('public')
@PublicRateLimit()
export class UserSessionController {
  constructor(
    private readonly challenges: ChallengeService,
    private readonly verifier: SignatureVerifierService,
    private readonly tokens: AuthTokenService,
    private readonly userspaces: UserspacesService,
    private readonly settings: SettingsService,
  ) {}

  @Post('challenge')
  @HttpCode(200)
  async challenge(@Body() dto: UserChallengeDto) {
    await this.checkRequest(dto.userspaceId, dto.scopes);
    return { challenge: this.challenges.issue('userspace-session', sessionScope(dto.userspaceId, dto.scopes)), expiresIn: this.tokens.userTtlSeconds };
  }

  @Post('login')
  @HttpCode(200)
  async login(@Body() dto: UserLoginDto) {
    // The challenge only works with the exact userspace and scopes it was issued for.
    const { publicKey, payload } = await this.verifier.verify(dto, 'userspace-session', sessionScope(dto.userspaceId, dto.scopes));
    const signedScopes = Array.isArray(payload.scopes) ? (payload.scopes as unknown[]) : [];
    if (sessionScope(undefined, signedScopes as string[]) !== sessionScope(undefined, dto.scopes) || (payload.userspaceId ?? undefined) !== dto.userspaceId) {
      throw new UnauthorizedException('The signed payload must contain the requested userspaceId and scopes');
    }
    await this.checkRequest(dto.userspaceId, dto.scopes);
    if (dto.userspaceId && !(await this.userspaces.hasAccessKey(dto.userspaceId, publicKey))) {
      throw new UnauthorizedException('This key is not an access key of the userspace');
    }
    const scopes = [...new Set(dto.scopes)].sort();
    const token = await this.tokens.issueUserToken({ sub: publicKey, userspaceId: dto.userspaceId, scopes });
    return { token, expiresIn: this.tokens.userTtlSeconds, scopes };
  }

  private async checkRequest(userspaceId: string | undefined, scopes: string[]) {
    const unknown = scopes.filter((s) => !isUserScope(s));
    if (unknown.length) throw new BadRequestException(`Unknown scope(s): ${unknown.join(', ')}`);
    if (scopes.includes('userspace/create')) {
      if (userspaceId || scopes.length > 1) throw new BadRequestException('"userspace/create" cannot be combined with a userspace or other scopes');
      if (!(await this.settings.isPublicCreationEnabled())) throw new ForbiddenException('Public userspace creation is disabled');
    } else {
      if (!userspaceId) throw new BadRequestException('userspaceId is required');
      await this.userspaces.requireUserspace(userspaceId);
    }
  }
}
