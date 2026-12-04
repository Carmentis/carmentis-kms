import { Module } from '@nestjs/common';
import { TypeOrmModule, type TypeOrmModuleOptions } from '@nestjs/typeorm';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { AppConfigService } from '../config/app-config.service';
import { EncryptionService } from './encryption.service';
import { ENTITIES } from './entities';
import { InitialSchema1700000000000 } from './migrations/1700000000000-initial-schema';
import { SigningKeyCertificates1700000000001 } from './migrations/1700000000001-signing-key-certificates';
import { Wallets1700000000002 } from './migrations/1700000000002-wallets';
import { OptionalWalletAdminKey1700000000003 } from './migrations/1700000000003-optional-wallet-admin-key';
import { LongAdminPublicKeys1700000000004 } from './migrations/1700000000004-long-admin-public-keys';

/** Builds the TypeORM options from config.toml: the database is chosen dynamically. */
export function buildTypeOrmOptions(cfg: AppConfigService): TypeOrmModuleOptions {
  EncryptionService.configure(cfg.encryptionKey);
  const common = { entities: ENTITIES, migrations: [InitialSchema1700000000000, SigningKeyCertificates1700000000001, Wallets1700000000002, OptionalWalletAdminKey1700000000003, LongAdminPublicKeys1700000000004], migrationsRun: true, synchronize: false };
  const db = cfg.config.database;
  if (db.type === 'sqlite') {
    const path = db.sqlite.path === ':memory:' ? ':memory:' : cfg.path(db.sqlite.path);
    if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
    return { ...common, type: 'better-sqlite3', database: path };
  }
  const pg = db.postgres;
  return {
    ...common,
    type: 'postgres',
    host: pg.host,
    port: pg.port,
    database: pg.database,
    username: pg.username,
    password: cfg.readSecretFile(pg.password_file),
    ssl: pg.ssl,
  };
}

@Module({
  imports: [
    TypeOrmModule.forRootAsync({ inject: [AppConfigService], useFactory: buildTypeOrmOptions }),
    TypeOrmModule.forFeature(ENTITIES),
  ],
  exports: [TypeOrmModule],
})
export class DatabaseModule {}
