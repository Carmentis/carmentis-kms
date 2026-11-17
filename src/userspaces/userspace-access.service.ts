import { ForbiddenException, Injectable, UnauthorizedException } from '@nestjs/common';
import type { Principal } from '../auth/auth.decorators';
import type { UserScope } from '../auth/user-scopes';
import { UserspacesService } from './userspaces.service';

/** Who may do what on a userspace. */
export type AccessPolicy = {
  /** Scope a userspace user must hold. */
  scope: UserScope;
  /** Administrators and API keys manage userspaces: they may perform management actions, never signatures. */
  managers: boolean;
};

/**
 * Authorizes a call on a userspace.
 *  - administrator / API key: allowed only when `policy.managers` (management and reads);
 *  - userspace user (JWT obtained by signing a challenge): same userspace, scope granted at login, and the
 *    access key must still exist (removing an access key cuts its sessions at once).
 */
@Injectable()
export class UserspaceAccessService {
  constructor(private readonly userspaces: UserspacesService) {}

  async authorize(principal: Principal | undefined, userspaceId: string, policy: AccessPolicy): Promise<void> {
    if (!principal) throw new UnauthorizedException('Authentication required');
    if (principal.type !== 'user') {
      if (policy.managers) return;
      throw new ForbiddenException('Administrators and API keys cannot perform this action');
    }
    if (principal.userspaceId !== userspaceId) throw new ForbiddenException('This session does not give access to this userspace');
    if (!principal.scopes.includes(policy.scope)) throw new ForbiddenException(`This session does not allow "${policy.scope}"`);
    if (!(await this.userspaces.hasAccessKey(userspaceId, principal.publicKey))) {
      throw new UnauthorizedException('This key is no longer an access key of the userspace');
    }
  }
}
