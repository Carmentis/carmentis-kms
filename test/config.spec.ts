import { existsSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AppConfigService } from '../src/config/app-config.service';

const tmp = () => mkdtempSync(join(tmpdir(), 'jwk-cfg-'));

describe('AppConfigService defaults', () => {
  const cwd = process.cwd();
  afterEach(() => process.chdir(cwd));

  it('works with no config file: defaults + generated secrets', () => {
    const dir = tmp();
    process.chdir(dir);
    const cfg = new AppConfigService(undefined);
    expect(cfg.config.database).toEqual({ type: 'sqlite', sqlite: { path: 'data/jwk-server.sqlite' } });
    expect(cfg.config.server.port).toBe(3000);
    expect(cfg.encryptionKey).toHaveLength(32);
    expect(existsSync(join(dir, 'secrets/db-encryption-key.txt'))).toBe(true);
    expect(statSync(join(dir, 'secrets/db-encryption-key.txt')).mode & 0o777).toBe(0o600);
    // A second start reuses the same key instead of regenerating it.
    expect(new AppConfigService(undefined).encryptionKey.equals(cfg.encryptionKey)).toBe(true);
  });

  it('fills the gaps of a partial file', () => {
    const dir = tmp();
    writeFileSync(join(dir, 'config.toml'), '[server]\nport = 4100\n');
    const cfg = new AppConfigService(join(dir, 'config.toml'));
    expect(cfg.config.server).toMatchObject({ port: 4100, host: '127.0.0.1' });
    expect(cfg.config.plugins.dir).toBe('plugins');
    expect(existsSync(join(dir, 'secrets/jwt-secret.txt'))).toBe(true); // relative to the config file
  });

  it('fails fast when an explicit CONFIG_PATH is missing, or generation is disabled', () => {
    const dir = tmp();
    expect(() => new AppConfigService(join(dir, 'nope.toml'))).toThrow(/not found/);
    writeFileSync(join(dir, 'c.toml'), '[security]\ngenerate_missing_secrets = false\n');
    expect(() => new AppConfigService(join(dir, 'c.toml'))).toThrow(/Encryption key file not found/);
  });

  it('rejects a malformed encryption key and invalid values', () => {
    const dir = tmp();
    writeFileSync(join(dir, 'k.txt'), 'not-hex');
    writeFileSync(join(dir, 'c.toml'), '[security]\nencryption_key_file = "k.txt"\n');
    expect(() => new AppConfigService(join(dir, 'c.toml'))).toThrow(/64 hex/);
    writeFileSync(join(dir, 'd.toml'), '[server]\nport = "x"\n');
    expect(() => new AppConfigService(join(dir, 'd.toml'))).toThrow(/Invalid configuration/);
    expect(readFileSync(join(dir, 'k.txt'), 'utf8')).toBe('not-hex'); // never overwritten
  });
});
