import { BadRequestException, Injectable, OnModuleDestroy } from '@nestjs/common';
import { randomBytes } from 'node:crypto';
import { AppConfigService } from '../config/app-config.service';

export type ChallengePurpose = 'admin-login' | 'userspace-session';

const MAX_PENDING = 20_000;

/**
 * Short-lived, single-use challenges kept in memory only (anti-replay).
 * A challenge is bound to a purpose (and optionally a scope) so it cannot be reused in another flow.
 */
@Injectable()
export class ChallengeService implements OnModuleDestroy {
  private readonly pending = new Map<string, { purpose: ChallengePurpose; scope?: string; expiresAt: number }>();
  private readonly ttlMs: number;
  private readonly purgeTimer: NodeJS.Timeout;

  constructor(config: AppConfigService) {
    this.ttlMs = config.config.security.challenge_ttl_seconds * 1000;
    this.purgeTimer = setInterval(() => this.purge(), 30_000);
    this.purgeTimer.unref();
  }

  onModuleDestroy() {
    clearInterval(this.purgeTimer);
  }

  issue(purpose: ChallengePurpose, scope?: string): string {
    if (this.pending.size >= MAX_PENDING) {
      this.purge();
      if (this.pending.size >= MAX_PENDING) throw new BadRequestException('Too many pending challenges, retry later');
    }
    const challenge = randomBytes(32).toString('base64');
    this.pending.set(challenge, { purpose, scope, expiresAt: Date.now() + this.ttlMs });
    return challenge;
  }

  /** Deletes the challenge before any check on its content: whatever happens next, it can never be replayed. */
  consume(challenge: string, purpose: ChallengePurpose, scope?: string): void {
    const entry = this.pending.get(challenge);
    this.pending.delete(challenge);
    if (!entry || entry.expiresAt < Date.now() || entry.purpose !== purpose || entry.scope !== scope) {
      throw new BadRequestException('Unknown, expired or already used challenge');
    }
  }

  private purge(): void {
    const now = Date.now();
    for (const [k, v] of this.pending) if (v.expiresAt < now) this.pending.delete(k);
  }
}
