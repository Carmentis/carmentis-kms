import { CanActivate, ForbiddenException, Injectable } from '@nestjs/common';
import { SettingsService } from '../settings/settings.service';

/** Rejects the request unless administrators enabled public userspace creation. */
@Injectable()
export class PublicModeGuard implements CanActivate {
  constructor(private readonly settings: SettingsService) {}

  async canActivate(): Promise<boolean> {
    if (!(await this.settings.isPublicCreationEnabled())) throw new ForbiddenException('Public userspace creation is disabled');
    return true;
  }
}
