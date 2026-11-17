import { Global, Module } from '@nestjs/common';
import { JwtModule } from '@nestjs/jwt';
import { TypeOrmModule } from '@nestjs/typeorm';
import { AppConfigService } from '../config/app-config.service';
import { durationToSeconds } from '../common/duration';
import { ApiKeyEntity } from '../database/entities';
import { AdminAuthController } from './admin-auth.controller';
import { AdminWhitelistService } from './admin-whitelist.service';
import { ApiKeysService } from './api-keys.service';
import { AuthGuard } from './auth.guard';
import { AuthTokenService } from './auth-token.service';
import { ChallengeService } from './challenge.service';
import { SignatureVerifierService } from './signature-verifier.service';

@Global()
@Module({
  imports: [
    TypeOrmModule.forFeature([ApiKeyEntity]),
    JwtModule.registerAsync({
      inject: [AppConfigService],
      useFactory: (cfg: AppConfigService) => ({
        secret: cfg.jwtSecret,
        signOptions: { algorithm: 'HS256', expiresIn: durationToSeconds(cfg.config.security.jwt_expires_in) },
      }),
    }),
  ],
  controllers: [AdminAuthController],
  providers: [
    ChallengeService,
    SignatureVerifierService,
    AdminWhitelistService,
    AuthTokenService,
    ApiKeysService,
    AuthGuard,
  ],
  exports: [ChallengeService, SignatureVerifierService, AuthTokenService, ApiKeysService, AuthGuard],
})
export class AuthModule {}
