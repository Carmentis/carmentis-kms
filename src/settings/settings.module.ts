import { Global, Module } from '@nestjs/common';
import { DatabaseModule } from '../database/database.module';
import { SettingsService } from './settings.service';

@Global()
@Module({ imports: [DatabaseModule], providers: [SettingsService], exports: [SettingsService] })
export class SettingsModule {}
