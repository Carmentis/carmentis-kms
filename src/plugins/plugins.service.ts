import { BadGatewayException, BadRequestException, ConflictException, Injectable, Logger, NotFoundException, NotImplementedException, type OnApplicationBootstrap } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import Ajv2020 from 'ajv/dist/2020';
import { Repository } from 'typeorm';
import { WalletEntity } from '../database/entities';
import { LOCAL_PLUGIN_DESCRIPTOR, LOCAL_PLUGIN_ID, LocalPlugin } from './local-plugin';
import {
  describe,
  keyCreateSchema,
  PLUGIN_METHODS,
  type Capability,
  type LoadedPlugin,
  type CreatedKey,
  type PluginDescriptor,
  type Secret,
} from './plugin-api';
import { PluginRegistryService } from './plugin-registry.service';
import { PluginRunnerService } from './plugin-runner.service';
import { SettingsService } from '../settings/settings.service';

const PRIVATE_JWK_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];

/** Single entry point for plugin operations: dispatches to the built-in local plugin or a sandboxed external one. */
@Injectable()
export class PluginsService implements OnApplicationBootstrap {
  private readonly logger = new Logger(PluginsService.name);
  /** Static capabilities of external plugins, read once from the module (dropped on install/uninstall). */
  private readonly capabilityCache = new Map<string, Capability[]>();
  private readonly local = new LocalPlugin();
  private readonly ajv = new Ajv2020({ allErrors: true, strict: false, useDefaults: true });

  constructor(
    private readonly registry: PluginRegistryService,
    private readonly runner: PluginRunnerService,
    private readonly settings: SettingsService,
    @InjectRepository(WalletEntity) private readonly wallets: Repository<WalletEntity>,
  ) {}

  count(): number {
    return 1 + this.registry.listInstalled().length;
  }

  /** Reads the static capabilities of every installed plugin once, at startup. */
  async onApplicationBootstrap(): Promise<void> {
    await Promise.all(this.registry.listInstalled().map((p) => this.capabilitiesFor(p.manifest.id).catch((e) => this.logger.warn(`Plugin ${p.manifest.id}: ${e.message}`))));
  }

  /** Installed plugins, the built-in local plugin first, with their static capabilities. */
  async list(): Promise<PluginDescriptor[]> {
    const base = [LOCAL_PLUGIN_DESCRIPTOR, ...this.registry.listInstalled().map(describe)];
    const listed = await Promise.all(
      base.map(async (d) => ({ ...d, capabilities: await this.capabilitiesFor(d.id).catch(() => undefined) })),
    );
    // A plugin whose capabilities cannot be read is not usable: left out rather than listed half-described.
    return listed.filter((d): d is PluginDescriptor & { capabilities: Capability[] } => d.capabilities !== undefined);
  }

  /** Catalog entries are never executed: no capabilities. */
  catalog(): (PluginDescriptor & { installed: boolean })[] {
    const installed = new Set(this.registry.listInstalled().map((p) => p.manifest.id));
    return this.registry.listCatalog().map((p) => ({
      ...describe(p),
      icon: p.iconFile ? `/api/admin/plugins/catalog/${p.manifest.id}/icon` : undefined,
      installed: installed.has(p.manifest.id),
    }));
  }

  icon(id: string, source: 'installed' | 'catalog') {
    return this.registry.icon(id, source);
  }

  assertInstalled(pluginId: string): void {
    if (pluginId !== LOCAL_PLUGIN_ID) this.registry.get(pluginId); // 404 when absent
  }

  async install(id: string) {
    return this.described(this.registry.install(id));
  }

  async installArchive(archive: Buffer) {
    return this.described(this.registry.installArchive(archive));
  }

  private async described(p: LoadedPlugin): Promise<PluginDescriptor> {
    this.capabilityCache.delete(p.manifest.id);
    try {
      return { ...describe(p), capabilities: await this.capabilitiesFor(p.manifest.id) };
    } catch (e) {
      this.registry.uninstall(p.manifest.id); // a plugin whose capabilities cannot be read stays uninstalled
      throw e;
    }
  }

  async uninstall(id: string): Promise<void> {
    if (id === LOCAL_PLUGIN_ID) throw new ConflictException('The built-in plugin cannot be uninstalled');
    this.registry.get(id);
    const inUse = await this.wallets.count({ where: { pluginId: id } });
    if (inUse > 0) throw new ConflictException(`Plugin ${id} is used by ${inUse} wallet(s)`);
    this.registry.uninstall(id);
    this.capabilityCache.delete(id);
    // A reinstalled plugin must be opened to the public again, explicitly.
    const open = await this.settings.getPublicPlugins();
    if (open.includes(id)) await this.settings.setPublicPlugins(open.filter((p) => p !== id));
  }

  /** Static capabilities of a plugin: read once from its module, then served from memory. */
  async capabilitiesFor(pluginId: string): Promise<Capability[]> {
    this.assertInstalled(pluginId);
    if (pluginId === LOCAL_PLUGIN_ID) return [...this.local.capabilities];
    const cached = this.capabilityCache.get(pluginId);
    if (cached) return cached;
    const out = await this.runner.run(this.registry.get(pluginId), 'describe', {});
    if (!Array.isArray(out) || out.some((c) => !c || typeof c.method !== 'string')) throw new BadGatewayException('The plugin returned invalid capabilities');
    this.capabilityCache.set(pluginId, out as Capability[]);
    return out as Capability[];
  }

  /** Validates `params` against the `key/create` schema the plugin declares now, then creates the key / access. */
  async createKey(pluginId: string, params: Record<string, unknown>): Promise<CreatedKey> {
    const caps = await this.capabilitiesFor(pluginId);
    if (!caps.some((c) => c.method === PLUGIN_METHODS.keyCreate)) throw new NotImplementedException(`Plugin ${pluginId} cannot create keys`);
    const schema = keyCreateSchema(caps);
    const checked = structuredClone(params ?? {});
    if (schema) {
      const validate = this.ajv.compile(schema);
      if (!validate(checked)) throw new BadRequestException(`Invalid key parameters: ${this.ajv.errorsText(validate.errors)}`);
    }
    const created = (await this.invoke(pluginId, PLUGIN_METHODS.keyCreate, { params: checked })) as CreatedKey;
    if (!created || typeof created.publicJwk !== 'object' || typeof created.secret !== 'object' || !created.publicJwk || !created.secret) {
      throw new BadGatewayException('The plugin returned an invalid key');
    }
    if (PRIVATE_JWK_MEMBERS.some((m) => m in created.publicJwk)) {
      throw new BadGatewayException('The plugin returned private material in the public key');
    }
    return created;
  }

  /**
   * Runs one method in a single call. The plugin validates its own parameters and answers 501 when it
   * does not implement the method (no capabilities pre-check, no stored list).
   */
  async invoke(
    pluginId: string,
    method: string,
    input: { secret?: Secret; params?: Record<string, unknown>; data?: Uint8Array },
  ): Promise<unknown> {
    this.assertInstalled(pluginId);
    if (pluginId === LOCAL_PLUGIN_ID) return this.local.handle(method, input);
    const out = await this.runner.run(this.registry.get(pluginId), 'handle', {
      method,
      secret: input.secret,
      params: input.params,
      data: input.data ? Buffer.from(input.data).toString('base64') : undefined,
    });
    if (out && typeof out === 'object' && typeof (out as { __bytes?: unknown }).__bytes === 'string') {
      return new Uint8Array(Buffer.from((out as { __bytes: string }).__bytes, 'base64'));
    }
    return out;
  }
}
