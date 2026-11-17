import { BadGatewayException, BadRequestException, ConflictException, Injectable, NotFoundException, UnprocessableEntityException } from '@nestjs/common';
import { CryptoEncoderFactory, JwkPublicSignatureKey, type SignatureJwk } from '@cmts-dev/carmentis-sdk-core';
import { InjectRepository } from '@nestjs/typeorm';
import { randomUUID } from 'node:crypto';
import { Repository } from 'typeorm';
import { SignatureVerifierService } from '../auth/signature-verifier.service';
import { SigningKeyEntity, UserspaceAccessKeyEntity, UserspaceEntity } from '../database/entities';
import { PLUGIN_METHODS } from '../plugins/plugin-api';
import { PluginsService } from '../plugins/plugins.service';
import { validateChain } from './certificates';

const MAX_METADATA_BYTES = 16 * 1024;
const now = () => new Date().toISOString();

export interface NewAccessKey {
  publicKey: string;
  label?: string;
}

@Injectable()
export class UserspacesService {
  constructor(
    @InjectRepository(UserspaceEntity) private readonly userspaces: Repository<UserspaceEntity>,
    @InjectRepository(UserspaceAccessKeyEntity) private readonly accessKeys: Repository<UserspaceAccessKeyEntity>,
    @InjectRepository(SigningKeyEntity) private readonly signingKeys: Repository<SigningKeyEntity>,
    private readonly plugins: PluginsService,
    private readonly verifier: SignatureVerifierService,
  ) {}

  async create(input: { label?: string; metadata?: Record<string, unknown>; createdBy: string; accessKeys?: NewAccessKey[] }) {
    const metadata = this.checkMetadata(input.metadata);
    const keys = await Promise.all(
      (input.accessKeys ?? []).map(async (k) => ({ publicKey: await this.verifier.canonicalPublicKey(k.publicKey), label: k.label ?? '' })),
    );
    const id = randomUUID();
    await this.userspaces.manager.transaction(async (tx) => {
      await tx.save(UserspaceEntity, { id, label: input.label ?? '', metadata, createdBy: input.createdBy, createdAt: now() });
      for (const k of new Map(keys.map((k) => [k.publicKey, k])).values()) {
        await tx.save(UserspaceAccessKeyEntity, { id: randomUUID(), userspaceId: id, publicKey: k.publicKey, label: k.label, createdAt: now() });
      }
    });
    return this.get(id);
  }

  list() {
    return this.userspaces.find({ order: { createdAt: 'DESC' } });
  }

  async get(id: string) {
    const u = await this.userspaces.findOne({ where: { id }, relations: { accessKeys: true } });
    if (!u) throw new NotFoundException('Userspace not found');
    return { ...u, accessKeys: u.accessKeys ?? [] };
  }

  async update(id: string, patch: { label?: string; metadata?: Record<string, unknown> }) {
    const u = await this.requireUserspace(id);
    if (patch.label !== undefined) u.label = patch.label;
    if (patch.metadata !== undefined) u.metadata = this.checkMetadata(patch.metadata);
    await this.userspaces.save(u);
    return this.get(id);
  }

  async remove(id: string): Promise<void> {
    await this.requireUserspace(id);
    await this.userspaces.delete({ id }); // cascades to access keys and signing keys
  }

  // ---------- access keys ----------

  async addAccessKey(userspaceId: string, input: NewAccessKey) {
    await this.requireUserspace(userspaceId);
    const publicKey = await this.verifier.canonicalPublicKey(input.publicKey);
    if (await this.accessKeys.findOne({ where: { userspaceId, publicKey } })) throw new ConflictException('Access key already registered');
    return this.accessKeys.save({ id: randomUUID(), userspaceId, publicKey, label: input.label ?? '', createdAt: now() });
  }

  async removeAccessKey(userspaceId: string, keyId: string): Promise<void> {
    const keys = await this.accessKeys.find({ where: { userspaceId } });
    if (!keys.some((k) => k.id === keyId)) throw new NotFoundException('Access key not found');
    if (keys.length === 1) throw new ConflictException('A userspace must keep at least one access key');
    await this.accessKeys.delete({ id: keyId });
  }

  async hasAccessKey(userspaceId: string, canonicalPublicKey: string): Promise<boolean> {
    return (await this.accessKeys.count({ where: { userspaceId, publicKey: canonicalPublicKey } })) > 0;
  }

  // ---------- signing keys ----------

  async createSigningKey(userspaceId: string, input: { pluginId: string; label?: string; params?: Record<string, unknown> }) {
    await this.requireUserspace(userspaceId); // a userspace is mandatory before any key creation
    const created = await this.plugins.createKey(input.pluginId, input.params ?? {});
    const saved = await this.signingKeys.save({
      id: randomUUID(),
      userspaceId,
      pluginId: input.pluginId,
      label: input.label ?? '',
      publicJwk: created.publicJwk,
      secret: created.secret,
      certificates: null,
      createdAt: now(),
    });
    return this.publicView(saved);
  }

  async listSigningKeys(userspaceId: string) {
    await this.requireUserspace(userspaceId);
    return (await this.signingKeys.find({ where: { userspaceId }, order: { createdAt: 'ASC' } })).map((k) => this.publicView(k));
  }

  async removeSigningKey(userspaceId: string, keyId: string): Promise<void> {
    const res = await this.signingKeys.delete({ id: keyId, userspaceId });
    if (!res.affected) throw new NotFoundException('Signing key not found');
  }

  /** Public key of a signing key, as a JWK or in the canonical Carmentis string encoding. */
  async getPublicKey(userspaceId: string, keyId: string, format: 'jwk' | 'carmentis') {
    const key = await this.signingKeys.findOne({ where: { id: keyId, userspaceId } });
    if (!key) throw new NotFoundException('Signing key not found');
    if (format === 'jwk') return key.publicJwk;
    try {
      const pub = await JwkPublicSignatureKey.fromJwk(key.publicJwk as SignatureJwk);
      return { publicKey: await CryptoEncoderFactory.defaultStringSignatureEncoder().encodePublicKey(pub) };
    } catch (e) {
      throw new UnprocessableEntityException(`This key cannot be encoded in Carmentis format: ${(e as Error).message}`);
    }
  }

  private async requireKey(userspaceId: string, keyId: string): Promise<SigningKeyEntity> {
    const key = await this.signingKeys.findOne({ where: { id: keyId, userspaceId } });
    if (!key) throw new NotFoundException('Signing key not found');
    return key;
  }

  async signRaw(userspaceId: string, keyId: string, data: Uint8Array): Promise<Uint8Array> {
    const key = await this.requireKey(userspaceId, keyId);
    const out = await this.plugins.invoke(key.pluginId, PLUGIN_METHODS.signRaw, { secret: key.secret, data });
    if (!(out instanceof Uint8Array)) throw new BadGatewayException('The plugin returned an invalid signature');
    return out;
  }

  /** Signature object (Carmentis JSON signature format), produced by the key's plugin. */
  async signJson(userspaceId: string, keyId: string, params: Record<string, unknown>) {
    const key = await this.requireKey(userspaceId, keyId);
    return this.plugins.invoke(key.pluginId, PLUGIN_METHODS.signJson, { secret: key.secret, params });
  }

  /** Computed now by the key's plugin (never stored), plus the features the server itself provides. */
  async capabilities(userspaceId: string, keyId: string) {
    const key = await this.requireKey(userspaceId, keyId);
    const plugin = await this.plugins.capabilitiesFor(key.pluginId, key.secret);
    return [
      ...plugin,
      {
        method: 'cert/import',
        description: 'Attach an X.509 chain (PEM, leaf first) whose leaf certifies this key',
        params: { type: 'object', properties: { chain: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 10 } }, required: ['chain'] },
      },
    ];
  }

  async getCertificates(userspaceId: string, keyId: string): Promise<{ chain: string[] }> {
    const key = await this.requireKey(userspaceId, keyId);
    if (!key.certificates?.length) throw new NotFoundException('No certificate attached to this key');
    return { chain: key.certificates };
  }

  /** Obtains a chain from the plugin (`fetch` = remote KMS, `self-signed` = generated) and attaches it. */
  async createCertificate(userspaceId: string, keyId: string, mode: 'fetch' | 'self-signed', params: Record<string, unknown>) {
    const key = await this.requireKey(userspaceId, keyId);
    const method = mode === 'fetch' ? PLUGIN_METHODS.certGet : PLUGIN_METHODS.certCreateSelfSigned;
    const out = (await this.plugins.invoke(key.pluginId, method, { secret: key.secret, params })) as { chain?: unknown };
    return this.importChain(userspaceId, keyId, out?.chain);
  }

  async csr(userspaceId: string, keyId: string, params: Record<string, unknown>): Promise<{ csr: string }> {
    const key = await this.requireKey(userspaceId, keyId);
    const out = (await this.plugins.invoke(key.pluginId, PLUGIN_METHODS.certCsr, { secret: key.secret, params })) as { csr?: unknown };
    if (typeof out?.csr !== 'string' || !out.csr.includes('CERTIFICATE REQUEST')) throw new BadGatewayException('The plugin returned an invalid CSR');
    return { csr: out.csr };
  }

  /** Attaches (replaces) the key's chain after checking it certifies this very key. */
  async importChain(userspaceId: string, keyId: string, chain: unknown): Promise<{ chain: string[] }> {
    const key = await this.requireKey(userspaceId, keyId);
    const checked = validateChain(chain, key.publicJwk);
    await this.signingKeys.update({ id: keyId }, { certificates: checked });
    return { chain: checked };
  }

  async requireUserspace(id: string) {
    const u = await this.userspaces.findOne({ where: { id } });
    if (!u) throw new NotFoundException('Userspace not found');
    return u;
  }

  /** Never exposes the secret. */
  private publicView(k: SigningKeyEntity) {
    return { id: k.id, userspaceId: k.userspaceId, pluginId: k.pluginId, label: k.label, publicJwk: k.publicJwk, certificates: k.certificates ?? null, createdAt: k.createdAt };
  }

  private checkMetadata(metadata: Record<string, unknown> | undefined): Record<string, unknown> {
    const value = metadata ?? {};
    if (JSON.stringify(value).length > MAX_METADATA_BYTES) throw new BadRequestException('metadata is too large');
    return value;
  }
}
