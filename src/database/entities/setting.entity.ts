import { Column, Entity, PrimaryColumn } from 'typeorm';

@Entity('settings')
export class SettingEntity {
  @PrimaryColumn('varchar', { length: 100 })
  key!: string;

  @Column('text')
  value!: string;
}
