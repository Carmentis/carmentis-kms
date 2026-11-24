import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { createHash, randomBytes } from 'node:crypto';
import { Repository } from 'typeorm';
import { WalletEntity } from '../database/entities';
import { WALLET_API_KEY_PREFIX } from './auth.decorators';

export const hashApiKey = (key: string) => createHash('sha256').update(key).digest('hex');

/** Wallet API keys (`wlt_…`): generation and resolution to a wallet id. Only the SHA-256 is stored. */
@Injectable()
export class WalletApiKeysService {
  constructor(@InjectRepository(WalletEntity) private readonly wallets: Repository<WalletEntity>) {}

  /** A fresh key and the hash to store. */
  generate(): { key: string; hash: string } {
    const key = `${WALLET_API_KEY_PREFIX}${randomBytes(32).toString('base64url')}`;
    return { key, hash: hashApiKey(key) };
  }

  /** Id of the wallet owning this key, or null. */
  async authenticate(key: string): Promise<string | null> {
    if (!key.startsWith(WALLET_API_KEY_PREFIX)) return null;
    const found = await this.wallets.findOne({ where: { apiKeyHash: hashApiKey(key) }, select: { id: true } });
    return found?.id ?? null;
  }
}
