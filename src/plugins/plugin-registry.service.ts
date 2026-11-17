import { BadRequestException, ConflictException, Injectable, Logger, NotFoundException } from '@nestjs/common';
import { randomBytes } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { extname, join, resolve, sep } from 'node:path';
import * as tar from 'tar';
import { AppConfigService } from '../config/app-config.service';
import { LOCAL_PLUGIN_ID } from './local-plugin';
import type { LoadedPlugin, PluginManifest } from './plugin-api';

const ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const MAX_ARCHIVE_ENTRIES = 2000;
const MAX_UNPACKED_BYTES = 50 * 1024 * 1024;
const MAX_ICON_BYTES = 256 * 1024;
const ICON_TYPES: Record<string, string> = { '.png': 'image/png', '.svg': 'image/svg+xml', '.webp': 'image/webp', '.jpg': 'image/jpeg', '.jpeg': 'image/jpeg' };

/**
 * Manages plugins on disk: catalog (installable) and installed plugins directory.
 * Plugins come from the catalog or from an uploaded archive, so they need not exist in the server's
 * source code. Nothing is executed here: only JSON manifests are read.
 */
@Injectable()
export class PluginRegistryService {
  private readonly logger = new Logger(PluginRegistryService.name);
  private readonly installedRoot: string;
  private readonly catalogRoot: string;

  constructor(config: AppConfigService) {
    this.installedRoot = config.path(config.config.plugins.dir);
    this.catalogRoot = config.path(config.config.plugins.catalog_dir);
  }

  listInstalled(): LoadedPlugin[] {
    return this.scan(this.installedRoot);
  }

  listCatalog(): LoadedPlugin[] {
    return this.scan(this.catalogRoot);
  }

  get(id: string): LoadedPlugin {
    const plugin = this.listInstalled().find((p) => p.manifest.id === id);
    if (!plugin) throw new NotFoundException(`Plugin not installed: ${id}`);
    return plugin;
  }

  install(id: string): LoadedPlugin {
    const source = this.listCatalog().find((p) => p.manifest.id === id);
    if (!source) throw new NotFoundException(`Plugin not in the catalog: ${id}`);
    this.assertInstallable(id);

    const tmp = this.freshTmp();
    cpSync(source.dir, tmp, { recursive: true });
    return this.commit(tmp, id);
  }

  /** Installs a plugin from a .tgz archive (npm pack layout or files at the root). */
  installArchive(archive: Buffer): LoadedPlugin {
    const work = mkdtempSync(join(tmpdir(), 'jwk-plugin-upload-'));
    const tmp = this.freshTmp();
    try {
      const file = join(work, 'plugin.tgz');
      writeFileSync(file, archive);
      const strip = this.inspectArchive(file);
      tar.extract({ file, cwd: tmp, strip, sync: true, preservePaths: false });

      const loaded = this.load(tmp);
      if (!loaded) throw new BadRequestException('Invalid plugin: missing or invalid "jwkPlugin" manifest in package.json');
      this.assertInstallable(loaded.manifest.id);
      return this.commit(tmp, loaded.manifest.id);
    } catch (e) {
      rmSync(tmp, { recursive: true, force: true });
      if (e instanceof BadRequestException || e instanceof ConflictException) throw e;
      throw new BadRequestException(`Unreadable plugin archive: ${(e as Error).message}`);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  }

  uninstall(id: string): void {
    const plugin = this.get(id); // 404 if absent; the path comes from the scan, not from user input
    rmSync(plugin.dir, { recursive: true, force: true });
    this.logger.log(`Plugin uninstalled: ${id}`);
  }

  // ---------- internals ----------

  private assertInstallable(id: string) {
    if (id === LOCAL_PLUGIN_ID) throw new ConflictException(`"${LOCAL_PLUGIN_ID}" is reserved for the built-in plugin`);
    if (existsSync(join(this.installedRoot, id))) throw new ConflictException(`Plugin already installed: ${id}`);
  }

  /** Temporary directory inside the plugins root (same filesystem, ignored by the scan: name starts with a dot). */
  private freshTmp(): string {
    mkdirSync(this.installedRoot, { recursive: true });
    const tmp = join(this.installedRoot, `.installing-${randomBytes(6).toString('hex')}`);
    mkdirSync(tmp);
    return tmp;
  }

  /** Atomic rename: never a half-installed plugin. */
  private commit(tmp: string, id: string): LoadedPlugin {
    renameSync(tmp, join(this.installedRoot, id));
    this.logger.log(`Plugin installed: ${id}`);
    return this.get(id);
  }

  /** Validates the archive before extracting anything. Returns the number of leading path components to strip. */
  private inspectArchive(file: string): number {
    let count = 0;
    let total = 0;
    let allUnderPackage = true;
    let problem: string | undefined;
    tar.list({
      file,
      sync: true,
      onReadEntry: (entry) => {
        count++;
        total += entry.size ?? 0;
        const parts = entry.path.split('/');
        if (!['File', 'OldFile', 'Directory'].includes(entry.type)) problem = `unsupported entry type (${entry.type}) for ${entry.path}`;
        if (entry.path.startsWith('/') || parts.includes('..')) problem = `unsafe path ${entry.path}`;
        if (parts[0] !== 'package') allUnderPackage = false;
        if (count > MAX_ARCHIVE_ENTRIES) problem = 'too many files';
        if (total > MAX_UNPACKED_BYTES) problem = 'archive too large once unpacked';
      },
    });
    if (problem) throw new BadRequestException(`Rejected archive: ${problem}`);
    if (count === 0) throw new BadRequestException('Empty archive');
    return allUnderPackage ? 1 : 0;
  }

  private scan(root: string): LoadedPlugin[] {
    if (!existsSync(root)) return [];
    return readdirSync(root, { withFileTypes: true })
      .filter((d) => d.isDirectory() && ID_RE.test(d.name) && d.name !== LOCAL_PLUGIN_ID)
      .flatMap((d): LoadedPlugin[] => {
        const plugin = this.load(join(root, d.name));
        if (!plugin || plugin.manifest.id !== d.name) {
          this.logger.warn(`Plugin ignored (invalid manifest): ${d.name}`);
          return [];
        }
        return [plugin];
      })
      .sort((a, b) => a.manifest.name.localeCompare(b.manifest.name));
  }

  /** Reads a plugin directory. Returns null if it is not a valid plugin. */
  private load(dir: string): LoadedPlugin | null {
    try {
      const pkg = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8'));
      const manifest = this.parseManifest(pkg.jwkPlugin);
      const entry = resolve(dir, typeof pkg.main === 'string' ? pkg.main : 'index.mjs');
      if (!manifest || !entry.startsWith(resolve(dir) + sep) || !existsSync(entry)) return null;
      return {
        manifest,
        dir: resolve(dir),
        entry,
        version: typeof pkg.version === 'string' ? pkg.version : undefined,
        iconFile: this.resolveIcon(dir, pkg.jwkPlugin?.icon),
      };
    } catch {
      return null;
    }
  }

  /**
   * Icon declared as `jwkPlugin.icon` (path relative to the plugin directory). Only a small image
   * file that really lives inside the plugin directory is accepted; anything else is ignored.
   */
  private resolveIcon(dir: string, declared: unknown): string | undefined {
    if (typeof declared !== 'string' || !declared) return undefined;
    try {
      const root = resolve(dir);
      const file = realpathSync(resolve(root, declared));
      if (!file.startsWith(realpathSync(root) + sep) || !ICON_TYPES[extname(file).toLowerCase()]) return undefined;
      const st = statSync(file);
      return st.isFile() && st.size <= MAX_ICON_BYTES ? file : undefined;
    } catch {
      return undefined;
    }
  }

  /** Icon of an installed plugin or catalog entry, with its content type. 404 when it has none. */
  icon(id: string, source: 'installed' | 'catalog'): { file: string; type: string } {
    const plugin = (source === 'installed' ? this.listInstalled() : this.listCatalog()).find((p) => p.manifest.id === id);
    if (!plugin?.iconFile) throw new NotFoundException('No icon');
    return { file: plugin.iconFile, type: ICON_TYPES[extname(plugin.iconFile).toLowerCase()] };
  }

  /** Normalizes the manifest: its content is not trusted. */
  private parseManifest(raw: any): PluginManifest | null {
    if (!raw || typeof raw !== 'object' || typeof raw.id !== 'string' || !ID_RE.test(raw.id) || typeof raw.name !== 'string') return null;
    return {
      id: raw.id,
      name: raw.name.slice(0, 200),
      description: typeof raw.description === 'string' ? raw.description.slice(0, 2000) : undefined,
    };
  }
}
