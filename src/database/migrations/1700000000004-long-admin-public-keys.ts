import { TableColumn, type MigrationInterface, type QueryRunner } from 'typeorm';

/** Admin public keys can be long: the wallet admin key column goes from 512 to 16384 characters. */
export class LongAdminPublicKeys1700000000004 implements MigrationInterface {
  name = 'LongAdminPublicKeys1700000000004';

  private column(length: number) {
    return new TableColumn({ name: 'adminPublicKey', type: 'varchar', length: String(length), isNullable: true });
  }

  async up(q: QueryRunner): Promise<void> {
    await q.changeColumn('wallets', 'adminPublicKey', this.column(16384));
  }

  async down(q: QueryRunner): Promise<void> {
    await q.changeColumn('wallets', 'adminPublicKey', this.column(512));
  }
}
