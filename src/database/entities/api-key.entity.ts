import { Column, Entity, Index, PrimaryColumn } from 'typeorm';

/** Global API key managing wallets (never signs). Only the SHA-256 of the key is stored. */
@Entity('api_keys')
export class ApiKeyEntity {
  @PrimaryColumn('varchar', { length: 36 })
  id!: string;

  @Column('varchar', { length: 200 })
  label!: string;

  @Index({ unique: true })
  @Column('varchar', { length: 64 })
  hash!: string;

  @Column('varchar', { length: 32 })
  createdAt!: string;

  @Column('varchar', { length: 32, nullable: true })
  revokedAt!: string | null;
}
