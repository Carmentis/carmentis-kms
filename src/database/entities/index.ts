import { ApiKeyEntity } from './api-key.entity';
import { SettingEntity } from './setting.entity';
import { SigningKeyEntity } from './signing-key.entity';
import { UserspaceAccessKeyEntity } from './userspace-access-key.entity';
import { UserspaceEntity } from './userspace.entity';

export { ApiKeyEntity, SettingEntity, SigningKeyEntity, UserspaceAccessKeyEntity, UserspaceEntity };
export const ENTITIES = [UserspaceEntity, UserspaceAccessKeyEntity, SigningKeyEntity, ApiKeyEntity, SettingEntity];
