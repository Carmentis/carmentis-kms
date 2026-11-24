// Public contract between the server and signing plugins.
//
// A plugin is a directory whose package.json carries a "jwkPlugin" manifest (read WITHOUT running
// the plugin code) and whose entry module default-exports a SigningPlugin. External plugins always
// run in a sandboxed child process; only the built-in "local" plugin runs in-process.

/** A JSON Schema (draft 2020-12) object describing the parameters of a method. */
export interface JsonSchema {
  $schema?: string;
  type?: string | string[];
  properties?: Record<string, unknown>;
  required?: string[];
  additionalProperties?: boolean | Record<string, unknown>;
  [keyword: string]: unknown;
}
export type Jwk = Record<string, unknown>;

/** Methods a plugin can implement. Names are stable: they are part of the public API contract. */
export const PLUGIN_METHODS = {
  keyCreate: 'key/create',
  keyPublic: 'key/public',
  signRaw: 'sign/raw',
  signJson: 'sign/json',
  certGet: 'cert/get',
  certCreateSelfSigned: 'cert/create-self-signed',
  certCsr: 'cert/csr',
} as const;
export type PluginMethodName = (typeof PLUGIN_METHODS)[keyof typeof PLUGIN_METHODS];

/** One feature a plugin supports. `params` is the JSON Schema of the method's parameters. */
export interface Capability {
  method: PluginMethodName | (string & {});
  params?: JsonSchema;
  description?: string;
}

export type Secret = Record<string, unknown>;

export interface PluginManifest {
  /** Must equal the plugin directory name. */
  id: string;
  name: string;
  description?: string;
}

export interface CreatedKey {
  /** Public key (never contains private members). */
  publicJwk: Jwk;
  /**
   * Opaque JSON handed back to the plugin on each operation: either the real private key, or the
   * configuration giving access to an external service (API key, key id...). Encrypted at rest.
   */
  secret: Secret;
}

export interface HandleInput {
  /** Absent for `key/create`. */
  secret?: Secret;
  params?: Record<string, unknown>;
  /** Raw bytes to sign (`sign/raw`). */
  data?: Uint8Array;
}

/** What a plugin module must export (default export). */
export interface SigningPlugin {
  /**
   * Features the plugin supports (including `key/create`), declared statically: a constant, read
   * once by the server when the plugin is loaded. It does not depend on any key.
   */
  readonly capabilities: readonly Capability[];
  /** Executes one method. Must throw `Error` with `code = 'UNSUPPORTED'` for a method it does not implement. */
  handle(method: string, input: HandleInput): Promise<unknown>;
}

export const UNSUPPORTED = 'UNSUPPORTED';

export interface LoadedPlugin {
  manifest: PluginManifest;
  dir: string;
  entry: string;
  version?: string;
  /** Absolute path of the validated icon file inside the plugin directory, if it declares one. */
  iconFile?: string;
}

/** Public view of a plugin (JSON API and templates). */
export interface PluginDescriptor {
  id: string;
  name: string;
  description?: string;
  version?: string;
  builtin: boolean;
  /** URL of the plugin icon, when it has one. */
  icon?: string;
  /** Static capabilities of the plugin. Absent for catalog entries (never executed). */
  capabilities?: Capability[];
}

export function describe(p: LoadedPlugin): PluginDescriptor {
  return {
    id: p.manifest.id,
    name: p.manifest.name,
    description: p.manifest.description,
    version: p.version,
    builtin: false,
    icon: p.iconFile ? `/api/plugins/${p.manifest.id}/icon` : undefined,
  };
}

export const keyCreateSchema = (caps: readonly Capability[] | undefined): JsonSchema | undefined =>
  caps?.find((c) => c.method === PLUGIN_METHODS.keyCreate)?.params;

/** Provided by the server itself (not by plugins): attach an X.509 chain to an existing key. */
export const CERT_IMPORT_CAPABILITY: Capability = {
  method: 'cert/import',
  description: 'Attach an X.509 chain (PEM, leaf first) whose leaf certifies this key',
  params: { type: 'object', properties: { chain: { type: 'array', items: { type: 'string' }, minItems: 1, maxItems: 10 } }, required: ['chain'] },
};
