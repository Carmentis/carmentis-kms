import { Column, Entity, JoinColumn, ManyToOne, PrimaryColumn } from 'typeorm';
import { encryptedJsonTransformer, jsonTransformer } from '../transformers';
import { UserspaceEntity } from './userspace.entity';

@Entity('signing_keys')
export class SigningKeyEntity {
  @PrimaryColumn('varchar', { length: 36 })
  id!: string;

  @Column('varchar', { length: 36 })
  userspaceId!: string;

  @Column('varchar', { length: 64 })
  pluginId!: string;

  @Column('varchar', { length: 200, default: '' })
  label!: string;

  @Column('text', { transformer: jsonTransformer })
  publicJwk!: Record<string, unknown>;

  /** Real private key, or access configuration to an external service (API key, key id...). Encrypted at rest. */
  @Column('text', { transformer: encryptedJsonTransformer })
  secret!: Record<string, unknown>;

  /** X.509 chain (PEM, leaf first). Public material, not encrypted. Null until one is attached. */
  @Column('text', { nullable: true, transformer: jsonTransformer })
  certificates!: string[] | null;

  @Column('varchar', { length: 32 })
  createdAt!: string;

  @ManyToOne(() => UserspaceEntity, (u) => u.signingKeys, { onDelete: 'CASCADE' })
  @JoinColumn({ name: 'userspaceId' })
  userspace?: UserspaceEntity;
}
