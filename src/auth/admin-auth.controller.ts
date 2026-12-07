import { Body, Controller, Logger, Get, HttpCode, Post, Query, Res, UnauthorizedException } from '@nestjs/common';
import { ApiExcludeEndpoint, ApiTags } from '@nestjs/swagger';
import type { Response } from 'express';
import { AppConfigService } from '../config/app-config.service';
import { AdminWhitelistService } from './admin-whitelist.service';
import { Auth, PublicRateLimit } from './auth.decorators';
import { ADMIN_COOKIE } from './auth.guard';
import { AuthTokenService } from './auth-token.service';
import { ChallengeService } from './challenge.service';
import { SignatureVerifierService } from './signature-verifier.service';
import { SignedChallengeDto } from './signed-challenge.dto';

@ApiTags('Administration')
@Controller('admin')
@Auth('public')
export class AdminAuthController {
  private readonly logger = new Logger(AdminAuthController.name);

  constructor(
    private readonly config: AppConfigService,
    private readonly challenges: ChallengeService,
    private readonly verifier: SignatureVerifierService,
    private readonly whitelist: AdminWhitelistService,
    private readonly tokens: AuthTokenService,
  ) {}

  @Get('login')
  @ApiExcludeEndpoint() // HTML page
  loginPage(@Res() res: Response, @Query('next') next?: string) {
    res.render('login', {
      title: 'Sign in',
      layout: false,
      relayUrl: this.config.config.admin.desk_relay_url,
      next: next?.startsWith('/admin') && !next.startsWith('//') ? next : '/admin',
    });
  }

  @Post('auth/challenge')
  @HttpCode(200)
  @PublicRateLimit()
  challenge() {
    return { challenge: this.challenges.issue('admin-login') };
  }

  @Post('auth/login')
  @HttpCode(200)
  @PublicRateLimit()
  async login(@Body() dto: SignedChallengeDto, @Res({ passthrough: true }) res: Response) {
    const { publicKey } = await this.verifier.verify(dto, 'admin-login');
    if (!this.whitelist.isAllowed(publicKey)) {
      this.logger.warn(`Login refused: key not in the administrator whitelist: ${publicKey}`);
      throw new UnauthorizedException('This key is not an authorized administrator');
    }
    this.logger.log(`Administrator logged in: ${publicKey}`);

    const token = await this.tokens.issueAdminToken(publicKey);
    res.cookie(ADMIN_COOKIE, token, {
      httpOnly: true,
      sameSite: 'lax',
      secure: process.env.NODE_ENV === 'production',
      maxAge: this.tokens.ttlSeconds * 1000,
    });
    return { success: true, token };
  }

  @Post('logout')
  @HttpCode(204)
  logout(@Res({ passthrough: true }) res: Response) {
    res.clearCookie(ADMIN_COOKIE);
  }
}
