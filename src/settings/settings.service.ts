import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { Repository } from 'typeorm';
import { AppConfigService } from '../config/app-config.service';
import { SettingEntity } from '../database/entities';

const PUBLIC_CREATION = 'userspaces.public_creation_enabled';

/** Runtime settings toggled by administrators, persisted in the database. */
@Injectable()
export class SettingsService {
  constructor(
    @InjectRepository(SettingEntity) private readonly repo: Repository<SettingEntity>,
    private readonly config: AppConfigService,
  ) {}

  async isPublicCreationEnabled(): Promise<boolean> {
    const row = await this.repo.findOne({ where: { key: PUBLIC_CREATION } });
    return row ? row.value === 'true' : this.config.config.userspaces.public_creation_enabled;
  }

  async setPublicCreationEnabled(enabled: boolean): Promise<void> {
    await this.repo.save({ key: PUBLIC_CREATION, value: String(enabled) });
  }
}
