import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';

const ALGORITHM = 'chacha20-poly1305';
const IV_LENGTH = 12;
const TAG_LENGTH = 16;

/** Authenticated encryption of secrets at rest: base64(iv | tag | ciphertext). */
export class EncryptionService {
  private static key: Buffer | undefined;

  static configure(key: Buffer): void {
    if (key.length !== 32) throw new Error('Encryption key must be 32 bytes');
    EncryptionService.key = key;
  }

  static encrypt(plain: string): string {
    const key = EncryptionService.requireKey();
    const iv = randomBytes(IV_LENGTH);
    const cipher = createCipheriv(ALGORITHM, key, iv, { authTagLength: TAG_LENGTH });
    const enc = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), enc]).toString('base64');
  }

  static decrypt(payload: string): string {
    const key = EncryptionService.requireKey();
    const data = Buffer.from(payload, 'base64');
    const iv = data.subarray(0, IV_LENGTH);
    const tag = data.subarray(IV_LENGTH, IV_LENGTH + TAG_LENGTH);
    const decipher = createDecipheriv(ALGORITHM, key, iv, { authTagLength: TAG_LENGTH });
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data.subarray(IV_LENGTH + TAG_LENGTH)), decipher.final()]).toString('utf8');
  }

  private static requireKey(): Buffer {
    if (!EncryptionService.key) throw new Error('EncryptionService is not configured');
    return EncryptionService.key;
  }
}
