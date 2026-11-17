/** Methods a userspace user can ask for when opening a session. Closed list: anything else is rejected. */
export const USER_SCOPES = [
  'userspace/create',
  'key/create',
  'capabilities/read',
  'sign/raw',
  'sign/json',
  'cert/read',
  'cert/create',
  'cert/csr',
  'cert/import',
] as const;
export type UserScope = (typeof USER_SCOPES)[number];

export const isUserScope = (v: unknown): v is UserScope => typeof v === 'string' && (USER_SCOPES as readonly string[]).includes(v);

/** Canonical challenge scope binding a challenge to one userspace and one set of scopes. */
export const sessionScope = (userspaceId: string | undefined, scopes: readonly string[]) =>
  `${userspaceId ?? ''}|${[...new Set(scopes)].sort().join(',')}`;
