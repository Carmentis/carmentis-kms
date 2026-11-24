import { Module } from '@nestjs/common';
import { DatabaseModule } from '../database/database.module';
import { PluginsModule } from '../plugins/plugins.module';
import { SettingsModule } from '../settings/settings.module';
import { ManageWalletsController } from './manage-wallets.controller';
import { PublicModeGuard } from './public-mode.guard';
import { WalletAdminController } from './wallet-admin.controller';
import { WalletController, WalletPublicKeyController } from './wallet.controller';
import { WalletsService } from './wallets.service';

@Module({
  imports: [DatabaseModule, PluginsModule, SettingsModule],
  // WalletAdminController first: its static routes (challenge, mine) must win over `:id`.
  controllers: [WalletAdminController, WalletPublicKeyController, WalletController, ManageWalletsController],
  providers: [WalletsService, PublicModeGuard],
  exports: [WalletsService],
})
export class WalletsModule {}
