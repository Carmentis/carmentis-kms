import { Module } from '@nestjs/common';
import { DatabaseModule } from '../database/database.module';
import { PluginsModule } from '../plugins/plugins.module';
import { AdminApiController } from './admin-api.controller';
import { UiController } from './ui.controller';

@Module({
  imports: [PluginsModule, DatabaseModule],
  controllers: [UiController, AdminApiController],
})
export class UiModule {}
