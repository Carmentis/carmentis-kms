import { Module } from '@nestjs/common';
import { PluginRegistryService } from './plugin-registry.service';
import { PluginRunnerService } from './plugin-runner.service';
import { PluginsAdminController, PluginsController } from './plugins.controller';
import { PluginsService } from './plugins.service';
import { DatabaseModule } from '../database/database.module';

@Module({
  imports: [DatabaseModule],
  controllers: [PluginsController, PluginsAdminController],
  providers: [PluginRegistryService, PluginRunnerService, PluginsService],
  exports: [PluginsService],
})
export class PluginsModule {}
