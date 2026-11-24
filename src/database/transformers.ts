import type { ValueTransformer } from 'typeorm';
import { EncryptionService } from './encryption.service';

/** JSON stored as text (portable between SQLite and PostgreSQL). */
export const jsonTransformer: ValueTransformer = {
  to: (v: unknown) => (v === undefined || v === null ? v : JSON.stringify(v)),
  from: (v: string | null) => (v === null || v === undefined ? v : JSON.parse(v)),
};

/** JSON encrypted at rest. Used for every secret (private keys, external access configuration). */
export const encryptedJsonTransformer: ValueTransformer = {
  to: (v: unknown) => (v === undefined || v === null ? v : EncryptionService.encrypt(JSON.stringify(v))),
  from: (v: string | null) => (v === null || v === undefined ? v : JSON.parse(EncryptionService.decrypt(v))),
};

/** Plain string encrypted at rest. */
export const encryptedStringTransformer: ValueTransformer = {
  to: (v: unknown) => (v === undefined || v === null ? v : EncryptionService.encrypt(String(v))),
  from: (v: string | null) => (v === null || v === undefined ? v : EncryptionService.decrypt(v)),
};
