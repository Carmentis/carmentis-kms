import { Module } from '@nestjs/common';
import { DatabaseModule } from '../database/database.module';
import { PluginsModule } from '../plugins/plugins.module';
import { PublicModeGuard } from './public-mode.guard';
import { SettingsModule } from '../settings/settings.module';
import { UserSessionController } from './user-session.controller';
import { UserspaceAccessService } from './userspace-access.service';
import { PublicUserspacesController, UserspacesController } from './userspaces.controller';
import { UserspacesService } from './userspaces.service';

@Module({
  imports: [DatabaseModule, PluginsModule, SettingsModule],
  controllers: [UserspacesController, PublicUserspacesController, UserSessionController],
  providers: [UserspacesService, UserspaceAccessService, PublicModeGuard],
  exports: [UserspacesService],
})
export class UserspacesModule {}
