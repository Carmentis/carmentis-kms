import { BadGatewayException, Injectable, NotFoundException, UnprocessableEntityException } from '@nestjs/common';
import { CryptoEncoderFactory, JwkPublicSignatureKey, type SignatureJwk } from '@cmts-dev/carmentis-sdk-core';
import { InjectRepository } from '@nestjs/typeorm';
import { randomBytes, randomUUID } from 'node:crypto';
import { Repository } from 'typeorm';
import { SignatureVerifierService } from '../auth/signature-verifier.service';
import { WalletApiKeysService } from '../auth/wallet-api-keys.service';
import { WalletEntity } from '../database/entities';
import { CERT_IMPORT_CAPABILITY, PLUGIN_METHODS, type Capability } from '../plugins/plugin-api';
import { PluginsService } from '../plugins/plugins.service';
import { validateChain } from './certificates';

const now = () => new Date().toISOString();
const ACTOR_SEED_BYTES = 32;

/** What the API exposes of a wallet: never the private key, the actor seed nor the API key hash. */
export interface WalletView {
  id: string;
  label: string;
  pluginId: string;
  publicJwk: Record<string, unknown>;
  adminPublicKey: string | null;
  certificates: string[] | null;
  createdBy: string;
  createdAt: string;
}

export interface NewWallet {
  adminPublicKey?: string;
  pluginId?: string;
  params?: Record<string, unknown>;
  label?: string;
  createdBy: string;
}

@Injectable()
export class WalletsService {
  constructor(
    @InjectRepository(WalletEntity) private readonly wallets: Repository<WalletEntity>,
    private readonly plugins: PluginsService,
    private readonly verifier: SignatureVerifierService,
    private readonly apiKeys: WalletApiKeysService,
  ) {}

  /**
   * Creates a wallet in one step: the plugin generates the private key, the server generates the actor seed
   * (plugins never see it) and the wallet API key. The API key is returned once, here only.
   */
  async create(input: NewWallet): Promise<WalletView & { apiKey: string }> {
    const adminPublicKey = input.adminPublicKey ? await this.verifier.canonicalPublicKey(input.adminPublicKey) : null;
    const pluginId = input.pluginId ?? 'local';
    const created = await this.plugins.createKey(pluginId, input.params ?? {});
    const { key, hash } = this.apiKeys.generate();
    const saved = await this.wallets.save(
      this.wallets.create({
        id: randomUUID(),
        label: input.label ?? '',
        pluginId,
        publicJwk: created.publicJwk,
        secret: created.secret,
        actorSeed: randomBytes(ACTOR_SEED_BYTES).toString('hex'),
        certificates: null,
        adminPublicKey,
        apiKeyHash: hash,
        createdBy: input.createdBy,
        createdAt: now(),
      }),
    );
    return { ...this.view(saved), apiKey: key };
  }

  async list(filter: { adminPublicKey?: string } = {}): Promise<WalletView[]> {
    const where = filter.adminPublicKey ? { adminPublicKey: await this.verifier.canonicalPublicKey(filter.adminPublicKey) } : {};
    return (await this.wallets.find({ where, order: { createdAt: 'DESC' } })).map((w) => this.view(w));
  }

  /** Wallets administered by this (canonical) key. */
  async listByAdmin(adminPublicKey: string): Promise<WalletView[]> {
    return (await this.wallets.find({ where: { adminPublicKey }, order: { createdAt: 'DESC' } })).map((w) => this.view(w));
  }

  async get(id: string): Promise<WalletView> {
    return this.view(await this.require(id));
  }

  /**
   * Loads a wallet for its admin key. Unknown wallet and wallet administered by another key give the same
   * 404, so that wallet ids cannot be probed.
   */
  async requireAdministeredBy(id: string, adminPublicKey: string): Promise<WalletEntity> {
    const w = await this.wallets.findOne({ where: { id } });
    if (!w || !w.adminPublicKey || w.adminPublicKey !== adminPublicKey) throw new NotFoundException('Wallet not found');
    return w;
  }

  async setAdminKey(id: string, publicKey: string): Promise<WalletView> {
    const w = await this.require(id);
    w.adminPublicKey = await this.verifier.canonicalPublicKey(publicKey);
    await this.wallets.update({ id }, { adminPublicKey: w.adminPublicKey });
    return this.view(w);
  }

  /** Replaces the wallet API key: the previous one stops working at once. The new key is returned once. */
  async rotateApiKey(id: string): Promise<{ id: string; apiKey: string }> {
    await this.require(id);
    const { key, hash } = this.apiKeys.generate();
    await this.wallets.update({ id }, { apiKeyHash: hash });
    return { id, apiKey: key };
  }

  /** Destroys the wallet: private key (or access configuration), actor seed and API key. */
  async remove(id: string): Promise<void> {
    const res = await this.wallets.delete({ id });
    if (!res.affected) throw new NotFoundException('Wallet not found');
  }

  // ---------- usage (wallet API key) ----------

  /** Public key, as a JWK or in the canonical Carmentis string encoding. */
  async getPublicKey(id: string, format: 'jwk' | 'carmentis') {
    const w = await this.require(id);
    if (format === 'jwk') return w.publicJwk;
    try {
      const pub = await JwkPublicSignatureKey.fromJwk(w.publicJwk as SignatureJwk);
      return { publicKey: await CryptoEncoderFactory.defaultStringSignatureEncoder().encodePublicKey(pub) };
    } catch (e) {
      throw new UnprocessableEntityException(`This key cannot be encoded in Carmentis format: ${(e as Error).message}`);
    }
  }

  async signRaw(id: string, data: Uint8Array): Promise<Uint8Array> {
    const w = await this.require(id);
    const out = await this.plugins.invoke(w.pluginId, PLUGIN_METHODS.signRaw, { secret: w.secret, data });
    if (!(out instanceof Uint8Array)) throw new BadGatewayException('The plugin returned an invalid signature');
    return out;
  }

  /** Signature object (Carmentis JSON signature format), produced by the wallet's plugin. */
  async signJson(id: string, params: Record<string, unknown>) {
    const w = await this.require(id);
    return this.plugins.invoke(w.pluginId, PLUGIN_METHODS.signJson, { secret: w.secret, params });
  }

  /** Static capabilities of the wallet's plugin that apply to an existing key, plus those the server provides. */
  async capabilities(id: string): Promise<Capability[]> {
    const w = await this.require(id);
    const plugin = await this.plugins.capabilitiesFor(w.pluginId);
    return [...plugin.filter((c) => c.method !== PLUGIN_METHODS.keyCreate), CERT_IMPORT_CAPABILITY];
  }

  async getCertificates(id: string): Promise<{ chain: string[] }> {
    const w = await this.require(id);
    if (!w.certificates?.length) throw new NotFoundException('No certificate attached to this wallet');
    return { chain: w.certificates };
  }

  /** Obtains a chain from the plugin (`fetch` = remote KMS, `self-signed` = generated) and attaches it. */
  async createCertificate(id: string, mode: 'fetch' | 'self-signed', params: Record<string, unknown>) {
    const w = await this.require(id);
    const method = mode === 'fetch' ? PLUGIN_METHODS.certGet : PLUGIN_METHODS.certCreateSelfSigned;
    const out = (await this.plugins.invoke(w.pluginId, method, { secret: w.secret, params })) as { chain?: unknown };
    return this.importChain(id, out?.chain);
  }

  async csr(id: string, params: Record<string, unknown>): Promise<{ csr: string }> {
    const w = await this.require(id);
    const out = (await this.plugins.invoke(w.pluginId, PLUGIN_METHODS.certCsr, { secret: w.secret, params })) as { csr?: unknown };
    if (typeof out?.csr !== 'string' || !out.csr.includes('CERTIFICATE REQUEST')) throw new BadGatewayException('The plugin returned an invalid CSR');
    return { csr: out.csr };
  }

  /** Attaches (replaces) the wallet's chain after checking it certifies this very key. */
  async importChain(id: string, chain: unknown): Promise<{ chain: string[] }> {
    const w = await this.require(id);
    const checked = validateChain(chain, w.publicJwk);
    await this.wallets.update({ id }, { certificates: checked });
    return { chain: checked };
  }

  private async require(id: string): Promise<WalletEntity> {
    const w = await this.wallets.findOne({ where: { id } });
    if (!w) throw new NotFoundException('Wallet not found');
    return w;
  }

  view(w: WalletEntity): WalletView {
    return {
      id: w.id,
      label: w.label,
      pluginId: w.pluginId,
      publicJwk: w.publicJwk,
      adminPublicKey: w.adminPublicKey,
      certificates: w.certificates ?? null,
      createdBy: w.createdBy,
      createdAt: w.createdAt,
    };
  }
}
