import { Table, TableForeignKey, TableIndex, type MigrationInterface, type QueryRunner, type TableColumnOptions } from 'typeorm';

const id = (name = 'id'): TableColumnOptions => ({ name, type: 'varchar', length: '36', isPrimary: name === 'id' });
const str = (name: string, length: number, extra: Partial<TableColumnOptions> = {}): TableColumnOptions => ({
  name,
  type: 'varchar',
  length: String(length),
  ...extra,
});
const text = (name: string): TableColumnOptions => ({ name, type: 'text' });

/** Written with the dialect-agnostic Table API so the same migration runs on SQLite and PostgreSQL. */
export class InitialSchema1700000000000 implements MigrationInterface {
  name = 'InitialSchema1700000000000';

  async up(q: QueryRunner): Promise<void> {
    await q.createTable(
      new Table({
        name: 'userspaces',
        columns: [id(), str('label', 200, { default: "''" }), text('metadata'), str('createdBy', 100), str('createdAt', 32)],
      }),
    );
    await q.createTable(
      new Table({
        name: 'userspace_access_keys',
        columns: [id(), str('userspaceId', 36), str('publicKey', 512), str('label', 200, { default: "''" }), str('createdAt', 32)],
      }),
    );
    await q.createIndex(
      'userspace_access_keys',
      new TableIndex({ columnNames: ['userspaceId', 'publicKey'], isUnique: true }),
    );
    await q.createForeignKey(
      'userspace_access_keys',
      new TableForeignKey({ columnNames: ['userspaceId'], referencedTableName: 'userspaces', referencedColumnNames: ['id'], onDelete: 'CASCADE' }),
    );
    await q.createTable(
      new Table({
        name: 'signing_keys',
        columns: [
          id(),
          str('userspaceId', 36),
          str('pluginId', 64),
          str('label', 200, { default: "''" }),
          text('publicJwk'),
          text('secret'),
          str('createdAt', 32),
        ],
      }),
    );
    await q.createForeignKey(
      'signing_keys',
      new TableForeignKey({ columnNames: ['userspaceId'], referencedTableName: 'userspaces', referencedColumnNames: ['id'], onDelete: 'CASCADE' }),
    );
    await q.createTable(
      new Table({
        name: 'api_keys',
        columns: [id(), str('label', 200), str('hash', 64), str('createdAt', 32), str('revokedAt', 32, { isNullable: true })],
      }),
    );
    await q.createIndex('api_keys', new TableIndex({ columnNames: ['hash'], isUnique: true }));
    await q.createTable(
      new Table({ name: 'settings', columns: [str('key', 100, { isPrimary: true }), text('value')] }),
    );
  }

  async down(q: QueryRunner): Promise<void> {
    for (const t of ['settings', 'api_keys', 'signing_keys', 'userspace_access_keys', 'userspaces']) {
      await q.dropTable(t, true);
    }
  }
}
