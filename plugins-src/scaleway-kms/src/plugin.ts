import { createHash, createPublicKey } from 'node:crypto';
import {
  CryptoEncoderFactory,
  JsonCanonicalUtf8Signer,
  JwkPublicSignatureKey,
  bytesToBase64Url,
  deriveJwtClaimsFromSignatureContext,
  determineJwsAlgorithm,
  utf8StringToBase64Url,
  type PrivateSignatureKey,
  type SignatureContext,
  type SignatureJwk,
} from '@cmts-dev/carmentis-sdk-core';

/**
 * Scaleway Key Manager signing plugin. It links an EXISTING asymmetric signing key: the private key never
 * leaves Scaleway. Nothing about the remote key is cached. Runs in the server's sandbox (empty env, fs
 * limited to its own folder), so the credentials always come from the wallet secret.
 *
 * Certificates (cert/*) are not supported yet.
 */

export interface PluginDeps {
  fetch: typeof globalThis.fetch;
  /** Defaults to https://api.scaleway.com (tests point it elsewhere). */
  apiUrl?: string;
}

interface Secret {
  /** Scaleway API secret key (stored encrypted by the server). */
  secretKey: string;
  region: string;
  keyId: string;
  /** JOSE algorithm of the key (ML-DSA-87, ES256…). */
  algorithm: string;
  /** ML-DSA only: raw public key (base64url), needed to compute mu. Public material, kept to save a call per signature. */
  publicKey?: string;
}

type Jwk = Record<string, unknown>;

/**
 * Scaleway algorithm -> how to sign with it.
 * - ML-DSA: `external_mu` (FIPS 204 message representative, computed here). The result is a standard pure
 *   ML-DSA signature over the message, whatever its size. (`message` mode is documented by Scaleway but
 *   not accepted by the API yet.)
 * - ECDSA: `digest` (hash computed here); Scaleway answers DER, converted to JOSE r||s.
 */
type AlgorithmSpec = { alg: string; keyType: string; mode: 'external_mu' } | { alg: string; keyType: string; mode: 'digest'; hash: string; ecSize: number; crv: string };
const ALGORITHMS: Record<string, AlgorithmSpec> = {
  ml_dsa_44: { alg: 'ML-DSA-44', keyType: 'ml-dsa-44', mode: 'external_mu' },
  ml_dsa_65: { alg: 'ML-DSA-65', keyType: 'ml-dsa-65', mode: 'external_mu' },
  ml_dsa_87: { alg: 'ML-DSA-87', keyType: 'ml-dsa-87', mode: 'external_mu' },
  ec_p256_sha256: { alg: 'ES256', keyType: 'ec', mode: 'digest', hash: 'sha256', ecSize: 32, crv: 'P-256' },
  ec_p384_sha384: { alg: 'ES384', keyType: 'ec', mode: 'digest', hash: 'sha384', ecSize: 48, crv: 'P-384' },
};
const BY_ALG = Object.fromEntries(Object.values(ALGORITHMS).map((a) => [a.alg, a]));

const KEY_CREATE_SCHEMA = {
  type: 'object',
  properties: {
    secretKey: { type: 'string', pattern: '^[0-9a-fA-F-]{36}$', format: 'password', description: 'Scaleway API secret key with Key Manager permissions (stored encrypted)' },
    region: { type: 'string', enum: ['fr-par', 'nl-ams', 'pl-waw'], default: 'fr-par', description: 'Region of the key' },
    keyId: { type: 'string', pattern: '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$', description: 'Id of an asymmetric signing key (ML-DSA-44/65/87, EC P-256/P-384)' },
  },
  required: ['secretKey', 'keyId'],
  additionalProperties: false,
};

const SIGN_JSON_SCHEMA = {
  type: 'object',
  properties: {
    payload: { description: 'JSON value to sign (an object for "jws")' },
    context: {
      type: 'object',
      properties: { purpose: { type: 'string', minLength: 1 }, signedAt: { type: 'integer' } },
      required: ['purpose'],
      additionalProperties: true,
    },
    signatureType: { type: 'string', enum: ['json-canonical+utf8', 'jws'], default: 'json-canonical+utf8' },
  },
  required: ['payload', 'context'],
  additionalProperties: false,
};

/** Static: a key that cannot sign (disabled, wrong usage) answers an error from handle() instead. */
export const CAPABILITIES = [
  { method: 'key/create', description: 'Link an existing asymmetric signing key of Scaleway Key Manager', params: KEY_CREATE_SCHEMA },
  { method: 'key/public', description: 'Public key as a JWK' },
  { method: 'sign/raw', description: 'Sign raw bytes (the key stays in Scaleway Key Manager)' },
  { method: 'sign/json', description: 'Sign a JSON payload (Carmentis JSON signature object)', params: SIGN_JSON_SCHEMA },
] as const;

const unsupported = (method: string) => Object.assign(new Error(`The Scaleway Key Manager plugin does not support ${method}`), { code: 'UNSUPPORTED' });
const inputError = (message: string) => Object.assign(new Error(message), { name: 'PluginInputError' });
const hasOwn = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);

const HTTP_ERRORS: Record<number, string> = {
  401: 'Scaleway rejected the secret key',
  403: 'Access denied by Scaleway: the secret key lacks Key Manager permissions on this key',
  404: 'Scaleway key not found (check the key id and the region)',
};

// ---------- FIPS 204 ----------

const shake256 = (...parts: Uint8Array[]): Buffer => {
  const h = createHash('shake256', { outputLength: 64 });
  for (const p of parts) h.update(p);
  return h.digest();
};

/**
 * External mu (FIPS 204, ML-DSA.Sign, pure mode, empty context):
 *   tr = SHAKE256(pk, 64);  M' = 0x00 || len(ctx) = 0x00 || M;  mu = SHAKE256(tr || M', 64)
 */
export function mlDsaExternalMu(publicKey: Uint8Array, message: Uint8Array): Buffer {
  return shake256(shake256(publicKey), Uint8Array.of(0x00, 0x00), message);
}

/** Scaleway returns ECDSA signatures as ASN.1 DER; JOSE and the SDK use fixed-size r||s (IEEE P1363). */
export function derToP1363(der: Uint8Array, size: number): Uint8Array {
  let o = 0;
  if (der[o++] !== 0x30) throw new Error('Invalid ECDSA signature');
  const seqLen = der[o++];
  if (seqLen & 0x80) o += seqLen & 0x7f;
  const readInt = (): Uint8Array => {
    if (der[o++] !== 0x02) throw new Error('Invalid ECDSA signature');
    const len = der[o++];
    let v = der.subarray(o, o + len);
    o += len;
    while (v.length > 0 && v[0] === 0) v = v.subarray(1);
    if (v.length > size) throw new Error('Invalid ECDSA signature');
    const out = new Uint8Array(size);
    out.set(v, size - v.length);
    return out;
  };
  const out = new Uint8Array(size * 2);
  out.set(readInt(), 0);
  out.set(readInt(), size);
  return out;
}

export function createPlugin(deps: PluginDeps) {
  const apiUrl = deps.apiUrl ?? 'https://api.scaleway.com';

  /** One Key Manager call. Errors are short and never contain the secret key. */
  async function scw(secret: Pick<Secret, 'secretKey' | 'region' | 'keyId'>, method: 'GET' | 'POST', path: string, body?: unknown): Promise<any> {
    const url = `${apiUrl}/key-manager/v1alpha1/regions/${encodeURIComponent(secret.region)}/keys/${encodeURIComponent(secret.keyId)}${path}`;
    let res: Response;
    try {
      res = await deps.fetch(url, {
        method,
        headers: { 'X-Auth-Token': secret.secretKey, 'Content-Type': 'application/json' },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(10_000),
      });
    } catch (e) {
      throw new Error(`Scaleway Key Manager unreachable: ${(e as Error).name}`);
    }
    if (!res.ok) {
      const known = HTTP_ERRORS[res.status];
      if (known) throw new Error(known);
      const detail = (await res.text().catch(() => '')).slice(0, 300);
      throw new Error(`Scaleway Key Manager request failed: HTTP ${res.status}${detail ? ` (${detail})` : ''}`);
    }
    return res.json();
  }

  const asSecret = (value: unknown): Secret => {
    const s = value as Partial<Secret> | undefined;
    if (!s || !s.secretKey || !s.region || !s.keyId || !s.algorithm || !hasOwn(BY_ALG, s.algorithm)) throw new Error('Missing or invalid key secret');
    return s as Secret;
  };

  /** Public key of the Scaleway key as a JWK; checks it matches the expected algorithm. */
  async function fetchPublicKey(secret: Pick<Secret, 'secretKey' | 'region' | 'keyId'>, spec: AlgorithmSpec): Promise<Jwk> {
    const { pem } = await scw(secret, 'GET', '/public-key');
    const key = createPublicKey(String(pem));
    const jwk = key.export({ format: 'jwk' }) as Jwk;
    if (key.asymmetricKeyType !== spec.keyType || (spec.mode === 'digest' && jwk.crv !== spec.crv)) {
      throw new Error(`Unexpected public key from Scaleway (${key.asymmetricKeyType}${jwk.crv ? ` ${jwk.crv}` : ''}) for ${spec.alg}`);
    }
    return { ...jwk, alg: spec.alg, use: 'sig', kid: secret.keyId };
  }

  async function signRaw(secret: Secret, data: Uint8Array): Promise<Uint8Array> {
    const spec = BY_ALG[secret.algorithm];
    if (spec.mode === 'external_mu' && !secret.publicKey) throw new Error('Missing or invalid key secret');
    const body =
      spec.mode === 'external_mu'
        ? { external_mu: mlDsaExternalMu(Buffer.from(secret.publicKey!, 'base64url'), data).toString('base64') }
        : { digest: createHash(spec.hash).update(data).digest().toString('base64') };
    const { signature } = await scw(secret, 'POST', '/sign', body);
    if (typeof signature !== 'string' || !signature) throw new Error('Scaleway Key Manager returned no signature');
    const sig = new Uint8Array(Buffer.from(signature, 'base64'));
    return spec.mode === 'digest' ? derToP1363(sig, spec.ecSize) : sig;
  }

  /** Adapter letting the Carmentis SDK sign with a key that lives in Scaleway. */
  const remotePrivateKey = (sign: (data: Uint8Array) => Promise<Uint8Array>, pub: JwkPublicSignatureKey): PrivateSignatureKey =>
    ({
      sign,
      getPublicKey: async () => pub,
      getScheme: () => pub.getScheme(),
      getSignatureSchemeId: () => pub.getSignatureSchemeId(),
      getPrivateKeyAsBytes: () => {
        throw new Error('The private key lives in Scaleway Key Manager');
      },
    }) as unknown as PrivateSignatureKey;

  async function signJson(secret: Secret, params: Record<string, unknown>) {
    const context = { signedAt: Date.now(), ...(params.context as object) } as SignatureContext;
    if (!context.purpose) throw inputError('context.purpose is required');
    const jwk = await fetchPublicKey(secret, BY_ALG[secret.algorithm]);
    const pub = await JwkPublicSignatureKey.fromJwk(jwk as SignatureJwk);
    const key = remotePrivateKey((data) => signRaw(secret, data), pub);
    if (params.signatureType === 'jws') {
      const payload = params.payload;
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw inputError('A "jws" payload must be a JSON object');
      // Same output as the SDK's JwsSigner, which needs the private JWK itself and cannot be used here.
      const header = { alg: determineJwsAlgorithm(jwk as SignatureJwk), typ: 'JWT', context, ...deriveJwtClaimsFromSignatureContext(context) };
      const signingInput = `${utf8StringToBase64Url(JSON.stringify(header))}.${utf8StringToBase64Url(JSON.stringify(payload))}`;
      const signature = await key.sign(new TextEncoder().encode(signingInput));
      return {
        signatureType: 'jws',
        jws: `${signingInput}.${bytesToBase64Url(signature)}`,
        publicKey: await CryptoEncoderFactory.defaultStringSignatureEncoder().encodePublicKey(pub),
      };
    }
    return new JsonCanonicalUtf8Signer().sign(key, context, params.payload);
  }

  async function createKey(params: Record<string, unknown>) {
    const base = { secretKey: String(params.secretKey), region: String(params.region ?? 'fr-par'), keyId: String(params.keyId).toLowerCase() };
    const info = await scw(base, 'GET', '');
    const scwAlg = info?.usage?.asymmetric_signing;
    if (typeof scwAlg !== 'string') throw inputError('The Scaleway key must be an asymmetric signing key');
    if (info.state !== 'enabled') throw inputError(`The Scaleway key is not enabled (state: ${String(info.state)})`);
    const spec = hasOwn(ALGORITHMS, scwAlg) ? ALGORITHMS[scwAlg] : undefined;
    if (!spec) throw inputError(`Unsupported Scaleway key algorithm: ${scwAlg} (supported: ${Object.keys(ALGORITHMS).join(', ')})`);
    const publicJwk = await fetchPublicKey(base, spec);
    const secret: Secret = { ...base, algorithm: spec.alg, ...(spec.mode === 'external_mu' ? { publicKey: String(publicJwk.pub) } : {}) };
    return { publicJwk, secret };
  }

  return {
    capabilities: CAPABILITIES,

    async handle(method: string, input: { secret?: Record<string, unknown>; params?: Record<string, unknown>; data?: Uint8Array }): Promise<unknown> {
      if (method === 'key/create') return createKey(input.params ?? {});
      if (!CAPABILITIES.some((c) => c.method === method)) throw unsupported(method);
      const secret = asSecret(input.secret);
      switch (method) {
        case 'key/public':
          return fetchPublicKey(secret, BY_ALG[secret.algorithm]);
        case 'sign/raw':
          if (!input.data) throw inputError('Missing data');
          return signRaw(secret, input.data);
        case 'sign/json':
          return signJson(secret, input.params ?? {});
        default:
          throw unsupported(method);
      }
    },
  };
}
