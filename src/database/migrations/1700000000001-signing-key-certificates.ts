import { TableColumn, type MigrationInterface, type QueryRunner } from 'typeorm';

/** Adds the optional X.509 chain (JSON array of PEM strings, leaf first) to signing keys. */
export class SigningKeyCertificates1700000000001 implements MigrationInterface {
  name = 'SigningKeyCertificates1700000000001';

  async up(q: QueryRunner): Promise<void> {
    await q.addColumn('signing_keys', new TableColumn({ name: 'certificates', type: 'text', isNullable: true }));
  }

  async down(q: QueryRunner): Promise<void> {
    await q.dropColumn('signing_keys', 'certificates');
  }
}
