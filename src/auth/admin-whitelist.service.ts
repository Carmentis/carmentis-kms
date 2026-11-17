import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { AppConfigService } from '../config/app-config.service';
import { SignatureVerifierService } from './signature-verifier.service';

/** Admin public keys allowed to log in (config.toml [admin].public_keys), compared in canonical form. */
@Injectable()
export class AdminWhitelistService implements OnModuleInit {
  private readonly logger = new Logger(AdminWhitelistService.name);
  private allowed = new Set<string>();

  constructor(
    private readonly config: AppConfigService,
    private readonly verifier: SignatureVerifierService,
  ) {}

  async onModuleInit() {
    const keys = this.config.config.admin.public_keys;
    // An invalid entry is a configuration error: fail fast rather than silently ignore it.
    this.allowed = new Set(await Promise.all(keys.map((k) => this.verifier.canonicalPublicKey(k))));
    if (this.allowed.size === 0) this.logger.warn('Admin whitelist is empty: nobody can log in');
  }

  isAllowed(canonicalPublicKey: string): boolean {
    return this.allowed.has(canonicalPublicKey);
  }
}
