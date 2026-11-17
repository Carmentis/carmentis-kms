import { Module } from '@nestjs/common';
import { APP_GUARD } from '@nestjs/core';
import { ThrottlerGuard, ThrottlerModule } from '@nestjs/throttler';
import { AuthGuard } from './auth/auth.guard';
import { AuthModule } from './auth/auth.module';
import { SameOriginGuard } from './common/same-origin.guard';
import { throttlerOptions } from './common/throttle';
import { AppConfigModule } from './config/config.module';
import { AppConfigService } from './config/app-config.service';
import { DatabaseModule } from './database/database.module';
import { PluginsModule } from './plugins/plugins.module';
import { SettingsModule } from './settings/settings.module';
import { UiModule } from './ui/ui.module';
import { UserspacesModule } from './userspaces/userspaces.module';

@Module({
  imports: [
    AppConfigModule,
    ThrottlerModule.forRootAsync({ inject: [AppConfigService], useFactory: throttlerOptions }),
    DatabaseModule,
    SettingsModule,
    AuthModule,
    PluginsModule,
    UserspacesModule,
    UiModule,
  ],
  providers: [
    // Order matters: rate limit first, then CSRF check, then authentication.
    { provide: APP_GUARD, useClass: ThrottlerGuard },
    { provide: APP_GUARD, useClass: SameOriginGuard },
    { provide: APP_GUARD, useExisting: AuthGuard },
  ],
})
export class AppModule {}
