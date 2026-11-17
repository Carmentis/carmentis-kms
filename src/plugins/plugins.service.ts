import { BadGatewayException, BadRequestException, ConflictException, Injectable, NotFoundException, NotImplementedException } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import Ajv2020 from 'ajv/dist/2020';
import { Repository } from 'typeorm';
import { SigningKeyEntity } from '../database/entities';
import { LOCAL_PLUGIN_DESCRIPTOR, LOCAL_PLUGIN_ID, LocalPlugin } from './local-plugin';
import {
  describe,
  keyCreateSchema,
  PLUGIN_METHODS,
  type Capability,
  type CreatedKey,
  type PluginDescriptor,
  type Secret,
} from './plugin-api';
import { PluginRegistryService } from './plugin-registry.service';
import { PluginRunnerService } from './plugin-runner.service';

const PRIVATE_JWK_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'];

/** Single entry point for plugin operations: dispatches to the built-in local plugin or a sandboxed external one. */
@Injectable()
export class PluginsService {
  private readonly local = new LocalPlugin();
  private readonly ajv = new Ajv2020({ allErrors: true, strict: false, useDefaults: true });

  constructor(
    private readonly registry: PluginRegistryService,
    private readonly runner: PluginRunnerService,
    @InjectRepository(SigningKeyEntity) private readonly keys: Repository<SigningKeyEntity>,
  ) {}

  count(): number {
    return 1 + this.registry.listInstalled().length;
  }

  /** Installed plugins, the built-in local plugin first. Capabilities are computed now (never stored). */
  async list(): Promise<PluginDescriptor[]> {
    const base = [LOCAL_PLUGIN_DESCRIPTOR, ...this.registry.listInstalled().map(describe)];
    return Promise.all(
      base.map(async (d) => {
        const capabilities = await this.capabilitiesFor(d.id).catch(() => null);
        return { ...d, capabilities };
      }),
    );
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

  install(id: string) {
    return describe(this.registry.install(id));
  }

  installArchive(archive: Buffer) {
    return describe(this.registry.installArchive(archive));
  }

  async uninstall(id: string): Promise<void> {
    if (id === LOCAL_PLUGIN_ID) throw new ConflictException('The built-in plugin cannot be uninstalled');
    this.registry.get(id);
    const inUse = await this.keys.count({ where: { pluginId: id } });
    if (inUse > 0) throw new ConflictException(`Plugin ${id} is used by ${inUse} key(s)`);
    this.registry.uninstall(id);
  }

  /** What the plugin (no secret) or one of its keys (with its secret) supports right now. */
  async capabilitiesFor(pluginId: string, secret?: Secret): Promise<Capability[]> {
    this.assertInstalled(pluginId);
    const out =
      pluginId === LOCAL_PLUGIN_ID
        ? this.local.capabilities()
        : await this.runner.run(this.registry.get(pluginId), 'capabilities', { secret });
    if (!Array.isArray(out) || out.some((c) => !c || typeof c.method !== 'string')) throw new BadGatewayException('The plugin returned invalid capabilities');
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
