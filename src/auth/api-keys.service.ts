import { Injectable, NotFoundException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { IsNull, Repository } from 'typeorm';
import { ApiKeyEntity } from '../database/entities';

const hash = (key: string) => createHash('sha256').update(key).digest('hex');

@Injectable()
export class ApiKeysService {
  constructor(@InjectRepository(ApiKeyEntity) private readonly repo: Repository<ApiKeyEntity>) {}

  /** Returns the plaintext key once: only its hash is stored. */
  async create(label: string): Promise<{ id: string; key: string }> {
    const key = `jwks_${randomBytes(32).toString('base64url')}`;
    const entity = this.repo.create({ id: randomUUID(), label: label.slice(0, 200), hash: hash(key), createdAt: new Date().toISOString(), revokedAt: null });
    await this.repo.save(entity);
    return { id: entity.id, key };
  }

  /** Returns the API key id if the key is valid and not revoked. */
  async authenticate(key: string): Promise<string | null> {
    if (!key.startsWith('jwks_')) return null;
    const found = await this.repo.findOne({ where: { hash: hash(key), revokedAt: IsNull() } });
    return found?.id ?? null;
  }

  list(): Promise<ApiKeyEntity[]> {
    return this.repo.find({ order: { createdAt: 'DESC' } });
  }

  async revoke(id: string): Promise<void> {
    const res = await this.repo.update({ id, revokedAt: IsNull() }, { revokedAt: new Date().toISOString() });
    if (!res.affected) throw new NotFoundException('API key not found or already revoked');
  }
}
