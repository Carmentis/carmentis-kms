import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { createHash } from 'node:crypto';
import { AppConfigService } from '../config/app-config.service';
import { SignatureVerifierService } from './signature-verifier.service';

/** SHA-256 (hex) of a canonical public key: a short stable identifier, however long the key is (e.g. ML-DSA). */
export const keyFingerprint = (canonicalPublicKey: string) => createHash('sha256').update(canonicalPublicKey).digest('hex');

/** Admin public keys allowed to log in (config.toml [admin].public_keys), compared in canonical form. */
@Injectable()
export class AdminWhitelistService implements OnModuleInit {
  private readonly logger = new Logger(AdminWhitelistService.name);
  private allowed = new Set<string>();
  private byFingerprint = new Map<string, string>();

  constructor(
    private readonly config: AppConfigService,
    private readonly verifier: SignatureVerifierService,
  ) {}

  async onModuleInit() {
    const keys = this.config.config.admin.public_keys;
    // An invalid entry is a configuration error: fail fast rather than silently ignore it.
    this.allowed = new Set(await Promise.all(keys.map((k) => this.verifier.canonicalPublicKey(k))));
    this.byFingerprint = new Map([...this.allowed].map((k) => [keyFingerprint(k), k]));
    if (this.allowed.size === 0) {
      this.logger.warn('Admin whitelist is empty: nobody can log in');
      return;
    }
    this.logger.log(`${this.allowed.size} administrator(s) authorized:`);
    for (const key of this.allowed) this.logger.log(`  - ${key}`);
  }

  /** The whitelisted key with this fingerprint, if any (a key removed from the config stops being resolved). */
  resolve(fingerprint: string): string | undefined {
    return this.byFingerprint.get(fingerprint);
  }

  isAllowed(canonicalPublicKey: string): boolean {
    return this.allowed.has(canonicalPublicKey);
  }
}
