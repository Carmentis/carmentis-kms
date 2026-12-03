import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { AppConfigService } from '../config/app-config.service';
import { SettingEntity } from '../database/entities';

const PUBLIC_CREATION = 'wallets.public_creation_enabled';
const PUBLIC_PLUGINS = 'wallets.public_plugins';

/** Runtime settings toggled by administrators, persisted in the database. */
@Injectable()
export class SettingsService {
  constructor(
    @InjectRepository(SettingEntity) private readonly repo: Repository<SettingEntity>,
    private readonly config: AppConfigService,
  ) {}

  async isPublicCreationEnabled(): Promise<boolean> {
    const row = await this.repo.findOne({ where: { key: PUBLIC_CREATION } });
    return row ? row.value === 'true' : this.config.config.wallets.public_creation_enabled;
  }

  async setPublicCreationEnabled(enabled: boolean): Promise<void> {
    await this.repo.save({ key: PUBLIC_CREATION, value: String(enabled) });
  }

  /** Ids of the plugins the public may create wallets with (may list plugins no longer installed). */
  async getPublicPlugins(): Promise<string[]> {
    const row = await this.repo.findOne({ where: { key: PUBLIC_PLUGINS } });
    if (!row) return [...this.config.config.wallets.public_plugins];
    try {
      const ids = JSON.parse(row.value);
      return Array.isArray(ids) ? ids.filter((x): x is string => typeof x === 'string') : [];
    } catch {
      return [];
    }
  }

  async setPublicPlugins(ids: string[]): Promise<void> {
    await this.repo.save({ key: PUBLIC_PLUGINS, value: JSON.stringify([...new Set(ids)]) });
  }
}
