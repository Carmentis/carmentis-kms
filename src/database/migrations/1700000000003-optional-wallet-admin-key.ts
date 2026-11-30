import { TableColumn, type MigrationInterface, type QueryRunner } from 'typeorm';

/** The wallet admin key becomes optional. */
export class OptionalWalletAdminKey1700000000003 implements MigrationInterface {
  name = 'OptionalWalletAdminKey1700000000003';

  private column(nullable: boolean) {
    return new TableColumn({ name: 'adminPublicKey', type: 'varchar', length: '512', isNullable: nullable });
  }

  async up(q: QueryRunner): Promise<void> {
    await q.changeColumn('wallets', 'adminPublicKey', this.column(true));
  }

  async down(q: QueryRunner): Promise<void> {
    await q.query(`UPDATE "wallets" SET "adminPublicKey" = '' WHERE "adminPublicKey" IS NULL`);
    await q.changeColumn('wallets', 'adminPublicKey', this.column(false));
  }
}
