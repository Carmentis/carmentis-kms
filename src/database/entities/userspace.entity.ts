import { Column, Entity, OneToMany, PrimaryColumn } from 'typeorm';
import { jsonTransformer } from '../transformers';
import { UserspaceAccessKeyEntity } from './userspace-access-key.entity';
import { SigningKeyEntity } from './signing-key.entity';

@Entity('userspaces')
export class UserspaceEntity {
  @PrimaryColumn('varchar', { length: 36 })
  id!: string;

  @Column('varchar', { length: 200, default: '' })
  label!: string;

  /** Free-form fields to ease management. */
  @Column('text', { transformer: jsonTransformer })
  metadata!: Record<string, unknown>;

  /** 'admin' | 'api-key:<id>' | 'public' */
  @Column('varchar', { length: 100 })
  createdBy!: string;

  /** ISO-8601 string (portable across SQLite and PostgreSQL). */
  @Column('varchar', { length: 32 })
  createdAt!: string;

  @OneToMany(() => UserspaceAccessKeyEntity, (k) => k.userspace)
  accessKeys?: UserspaceAccessKeyEntity[];

  @OneToMany(() => SigningKeyEntity, (k) => k.userspace)
  signingKeys?: SigningKeyEntity[];
}
