import { Body, Controller, Delete, Get, HttpCode, Param, ParseUUIDPipe, Post, Put, Req } from '@nestjs/common';
import { ApiBearerAuth, ApiTags } from '@nestjs/swagger';
import { InjectRepository } from '@nestjs/typeorm';
import { ArrayMaxSize, IsArray, IsBoolean, IsString, MaxLength, MinLength } from 'class-validator';
import { IsNull, Repository } from 'typeorm';
import { ApiKeysService } from '../auth/api-keys.service';
import type { AuthedRequest } from '../auth/auth.decorators';
import { ApiKeyEntity, WalletEntity } from '../database/entities';
import { PluginsService } from '../plugins/plugins.service';
import { SettingsService } from '../settings/settings.service';

class SetPublicModeDto {
  @IsBoolean() enabled!: boolean;
}

class SetPublicPluginsDto {
  @IsArray() @ArrayMaxSize(100) @IsString({ each: true }) @MaxLength(64, { each: true }) pluginIds!: string[];
}

class CreateApiKeyDto {
  @IsString() @MinLength(1) @MaxLength(200) label!: string;
}

/** JSON endpoints backing the admin dashboard (administrator only). */
@ApiTags('Administration')
@ApiBearerAuth()
@Controller('api/admin')
export class AdminApiController {
  constructor(
    private readonly settings: SettingsService,
    private readonly apiKeys: ApiKeysService,
    private readonly plugins: PluginsService,
    @InjectRepository(WalletEntity) private readonly wallets: Repository<WalletEntity>,
    @InjectRepository(ApiKeyEntity) private readonly apiKeyRepo: Repository<ApiKeyEntity>,
  ) {}

  @Get('overview')
  async overview(@Req() req: AuthedRequest) {
    return {
      admin: req.principal?.type === 'admin' ? req.principal.publicKey : null,
      wallets: await this.wallets.count(),
      plugins: this.plugins.count(),
      apiKeys: await this.apiKeyRepo.count({ where: { revokedAt: IsNull() } }),
      publicCreationEnabled: await this.settings.isPublicCreationEnabled(),
      publicPlugins: await this.settings.getPublicPlugins(),
    };
  }

  /** Plugins the public may create wallets with. Each must be installed. */
  @Put('settings/public-plugins')
  async setPublicPlugins(@Body() dto: SetPublicPluginsDto) {
    for (const id of dto.pluginIds) this.plugins.assertInstalled(id); // 404 for an unknown plugin
    await this.settings.setPublicPlugins(dto.pluginIds);
    return { publicPlugins: await this.settings.getPublicPlugins() };
  }

  @Put('settings/public-mode')
  async setPublicMode(@Body() dto: SetPublicModeDto) {
    await this.settings.setPublicCreationEnabled(dto.enabled);
    return { publicCreationEnabled: dto.enabled };
  }

  @Get('api-keys')
  async listApiKeys() {
    // The hash never leaves the server.
    return (await this.apiKeys.list()).map(({ id, label, createdAt, revokedAt }) => ({ id, label, createdAt, revokedAt }));
  }

  /** The plaintext key is returned once, here only. */
  @Post('api-keys')
  createApiKey(@Body() dto: CreateApiKeyDto) {
    return this.apiKeys.create(dto.label.trim());
  }

  @Delete('api-keys/:id')
  @HttpCode(204)
  revokeApiKey(@Param('id', ParseUUIDPipe) id: string) {
    return this.apiKeys.revoke(id);
  }
}
