import { Injectable, Logger } from '@nestjs/common';
import { randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, resolve } from 'node:path';
import { parse } from 'smol-toml';
import { configSchema, type AppConfig } from './app-config.schema';

/** Loads and validates config.toml once, and resolves the files it references. */
@Injectable()
export class AppConfigService {
  readonly config: AppConfig;
  readonly baseDir: string;
  /** 32-byte key encrypting secrets stored in the database. */
  readonly encryptionKey: Buffer;
  readonly jwtSecret: string;

  private readonly logger = new Logger(AppConfigService.name);

  /**
   * Every setting has a default, so the file may be omitted or partial:
   * - CONFIG_PATH set -> the file must exist;
   * - otherwise ./config.toml is used if present, else built-in defaults (paths relative to the cwd).
   */
  constructor(configPath: string | undefined = process.env.CONFIG_PATH) {
    const file = resolve(configPath ?? 'config.toml');
    let raw: unknown = {};
    if (existsSync(file)) {
      raw = parse(readFileSync(file, 'utf8'));
      this.baseDir = dirname(file);
    } else if (configPath) {
      throw new Error(`Configuration file not found: ${file}`);
    } else {
      this.baseDir = process.cwd();
      this.logger.warn(`No config.toml found: using built-in defaults (data and secrets under ${this.baseDir})`);
    }

    const parsed = configSchema.safeParse(raw);
    if (!parsed.success) {
      const details = parsed.error.issues.map((i) => `${i.path.join('.') || '(root)'}: ${i.message}`).join('; ');
      throw new Error(`Invalid configuration ${file}: ${details}`);
    }
    this.config = parsed.data;

    const generate = this.config.security.generate_missing_secrets;
    this.encryptionKey = this.readEncryptionKey(this.path(this.config.security.encryption_key_file), generate);
    this.jwtSecret = this.readOrCreateSecret(this.path(this.config.security.jwt_secret_file), generate);
  }

  /** Relative paths in config.toml are relative to the config file. */
  path(p: string): string {
    return isAbsolute(p) ? p : resolve(this.baseDir, p);
  }

  /** Reads the content of a file referenced from config.toml (e.g. a password), trimmed. */
  readSecretFile(p: string): string {
    const file = this.path(p);
    if (!existsSync(file)) throw new Error(`Secret file not found: ${file}`);
    return readFileSync(file, 'utf8').trim();
  }

  private readEncryptionKey(file: string, generate: boolean): Buffer {
    if (!existsSync(file)) {
      if (!generate) {
        throw new Error(`Encryption key file not found: ${file} (create one with: openssl rand -hex 32 > ${file})`);
      }
      this.writeSecret(file, randomBytes(32).toString('hex'));
      this.logger.warn(`Generated a new database encryption key: ${file}. BACK IT UP: without it stored wallets (private keys, actor seeds) are unrecoverable.`);
    }
    const hex = readFileSync(file, 'utf8').trim();
    if (!/^[0-9a-fA-F]{64}$/.test(hex)) throw new Error(`Encryption key file ${file} must contain 64 hex characters (32 bytes)`);
    return Buffer.from(hex, 'hex');
  }

  private writeSecret(file: string, value: string): void {
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, value + '\n', { mode: 0o600 });
    chmodSync(file, 0o600);
  }

  private readOrCreateSecret(file: string, generate: boolean): string {
    if (!existsSync(file)) {
      if (!generate) throw new Error(`JWT secret file not found: ${file}`);
      this.writeSecret(file, randomBytes(48).toString('base64url'));
    }
    const secret = readFileSync(file, 'utf8').trim();
    if (secret.length < 32) throw new Error(`JWT secret in ${file} is too short (min 32 characters)`);
    return secret;
  }
}
