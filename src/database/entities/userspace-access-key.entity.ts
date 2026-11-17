import { Column, Entity, Index, JoinColumn, ManyToOne, PrimaryColumn } from 'typeorm';
import { UserspaceEntity } from './userspace.entity';

/** Public key authenticating a user of a userspace. The server never stores the private part. */
@Entity('userspace_access_keys')
@Index(['userspaceId', 'publicKey'], { unique: true })
export class UserspaceAccessKeyEntity {
  @PrimaryColumn('varchar', { length: 36 })
  id!: string;

  @Column('varchar', { length: 36 })
  userspaceId!: string;

  /** Canonical string encoding of @cmts-dev/carmentis-sdk-core. */
  @Column('varchar', { length: 512 })
  publicKey!: string;

  @Column('varchar', { length: 200, default: '' })
  label!: string;

  @Column('varchar', { length: 32 })
  createdAt!: string;

  @ManyToOne(() => UserspaceEntity, (u) => u.accessKeys, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'userspaceId' })
  userspace?: UserspaceEntity;
}
