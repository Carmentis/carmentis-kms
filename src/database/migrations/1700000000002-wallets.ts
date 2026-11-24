import { Table, TableIndex, type MigrationInterface, type QueryRunner } from 'typeorm';

/**
 * Replaces userspaces (access keys + signing keys) with wallets. Existing userspaces and signing keys are
 * dropped: there is no data migration.
 */
export class Wallets1700000000002 implements MigrationInterface {
  name = 'Wallets1700000000002';

  async up(q: QueryRunner): Promise<void> {
    for (const t of ['signing_keys', 'userspace_access_keys', 'userspaces']) await q.dropTable(t, true);
    await q.createTable(
      new Table({
        name: 'wallets',
        columns: [
          { name: 'id', type: 'varchar', length: '36', isPrimary: true },
          { name: 'label', type: 'varchar', length: '200', default: "''" },
          { name: 'pluginId', type: 'varchar', length: '64' },
          { name: 'publicJwk', type: 'text' },
          { name: 'secret', type: 'text' },
          { name: 'actorSeed', type: 'text' },
          { name: 'certificates', type: 'text', isNullable: true },
          { name: 'adminPublicKey', type: 'varchar', length: '512' },
          { name: 'apiKeyHash', type: 'varchar', length: '64' },
          { name: 'createdBy', type: 'varchar', length: '100' },
          { name: 'createdAt', type: 'varchar', length: '32' },
        ],
      }),
    );
    await q.createIndex('wallets', new TableIndex({ columnNames: ['adminPublicKey'] }));
    await q.createIndex('wallets', new TableIndex({ columnNames: ['apiKeyHash'], isUnique: true }));
  }

  async down(q: QueryRunner): Promise<void> {
    await q.dropTable('wallets', true);
  }
}
