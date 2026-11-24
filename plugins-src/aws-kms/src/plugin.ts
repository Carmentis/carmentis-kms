import { createHash, createPublicKey } from 'node:crypto';
import { DescribeKeyCommand, GetPublicKeyCommand, SignCommand } from '@aws-sdk/client-kms';
import {
  CryptoEncoderFactory,
  JsonCanonicalUtf8Signer,
  JwkPublicSignatureKey,
  bytesToBase64Url,
  determineJwsAlgorithm,
  deriveJwtClaimsFromSignatureContext,
  utf8StringToBase64Url,
  type PrivateSignatureKey,
  type SignatureContext,
  type SignatureJwk,
} from '@cmts-dev/carmentis-sdk-core';

/**
 * Amazon KMS signing plugin. It links an EXISTING asymmetric KMS key (SIGN_VERIFY): the private key
 * never leaves AWS. Everything is asynchronous and computed on demand; nothing about the remote key
 * is cached. Runs in the server's sandbox (empty env, fs limited to its own folder), so credentials
 * are always passed explicitly.
 */

/** Minimal client surface (the real KMSClient satisfies it; tests inject a fake). */
export interface KmsLike {
  send(command: any): Promise<any>;
}
export interface Credentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  region: string;
}
export interface PluginDeps {
  clientFactory(credentials: Credentials): KmsLike;
}

interface Secret extends Credentials {
  /** Resolved key ARN. */
  keyId: string;
  /** JOSE algorithm used with this key (ES256, PS256…). */
  algorithm: string;
}

type Jwk = Record<string, unknown>;

const ALGORITHMS: Record<string, { kms: string; hash: string; ecSize?: number }> = {
  ES256: { kms: 'ECDSA_SHA_256', hash: 'sha256', ecSize: 32 },
  ES384: { kms: 'ECDSA_SHA_384', hash: 'sha384', ecSize: 48 },
  ES512: { kms: 'ECDSA_SHA_512', hash: 'sha512', ecSize: 66 },
  ES256K: { kms: 'ECDSA_SHA_256', hash: 'sha256', ecSize: 32 },
  RS256: { kms: 'RSASSA_PKCS1_V1_5_SHA_256', hash: 'sha256' },
  RS384: { kms: 'RSASSA_PKCS1_V1_5_SHA_384', hash: 'sha384' },
  RS512: { kms: 'RSASSA_PKCS1_V1_5_SHA_512', hash: 'sha512' },
  PS256: { kms: 'RSASSA_PSS_SHA_256', hash: 'sha256' },
  PS384: { kms: 'RSASSA_PSS_SHA_384', hash: 'sha384' },
  PS512: { kms: 'RSASSA_PSS_SHA_512', hash: 'sha512' },
};
const RSA_ALGS = ['RS256', 'PS256', 'RS384', 'PS384', 'RS512', 'PS512'];
const BY_KEY_SPEC: Record<string, string[]> = {
  ECC_NIST_P256: ['ES256'],
  ECC_NIST_P384: ['ES384'],
  ECC_NIST_P521: ['ES512'],
  ECC_SECG_P256K1: ['ES256K'],
  RSA_2048: RSA_ALGS,
  RSA_3072: RSA_ALGS,
  RSA_4096: RSA_ALGS,
};

const KEY_CREATE_SCHEMA = {
  type: 'object',
  properties: {
    accessKeyId: { type: 'string', minLength: 16, maxLength: 128, description: 'AWS access key id' },
    secretAccessKey: { type: 'string', minLength: 1, maxLength: 256, format: 'password', description: 'AWS secret access key (stored encrypted)' },
    sessionToken: { type: 'string', maxLength: 4096, format: 'password', description: 'Session token, for temporary credentials (optional)' },
    region: { type: 'string', pattern: '^[a-z]{2}(-[a-z]+)+-\\d$', description: 'AWS region, e.g. eu-west-1' },
    keyId: { type: 'string', minLength: 1, maxLength: 2048, description: 'KMS key id, key ARN or alias (alias/my-key) of an asymmetric SIGN_VERIFY key' },
    algorithm: { type: 'string', enum: RSA_ALGS, description: 'RSA keys only: signature algorithm (default RS256)' },
  },
  required: ['accessKeyId', 'secretAccessKey', 'region', 'keyId'],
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

const unsupported = (method: string) => Object.assign(new Error(`The Amazon KMS plugin does not support ${method}`), { code: 'UNSUPPORTED' });

const AWS_ERRORS: Record<string, string> = {
  AccessDeniedException: 'Access denied by AWS: the credentials lack the required kms permission on this key',
  NotFoundException: 'KMS key not found (check the key id / alias and the region)',
  DisabledException: 'The KMS key is disabled',
  KMSInvalidStateException: 'The KMS key is in a state that does not allow this operation',
  UnrecognizedClientException: 'AWS rejected the access key id',
  InvalidSignatureException: 'AWS rejected the secret access key',
  ExpiredTokenException: 'The AWS session token has expired',
  IncompleteSignature: 'AWS rejected the credentials',
};

/** Short, credential-free message for any AWS / network failure. */
function fail(e: unknown): never {
  const err = e as { name?: string; code?: string; message?: string };
  const known = err.name && AWS_ERRORS[err.name];
  if (known) throw new Error(known);
  if (err.code === 'UNSUPPORTED' || err.name === 'PluginInputError') throw e;
  throw new Error(`Amazon KMS request failed: ${err.name ?? err.code ?? 'error'}${err.message ? ` (${String(err.message).slice(0, 200)})` : ''}`);
}

/** KMS returns ECDSA signatures as ASN.1 DER; JOSE and the other plugins use fixed-size r||s (IEEE P1363). */
export function derToP1363(der: Uint8Array, size: number): Uint8Array {
  let o = 0;
  if (der[o++] !== 0x30) throw new Error('Invalid ECDSA signature');
  const seqLen = der[o++];
  if (seqLen & 0x80) o += seqLen & 0x7f; // long form (P-521)
  const readInt = (): Uint8Array => {
    if (der[o++] !== 0x02) throw new Error('Invalid ECDSA signature');
    const len = der[o++];
    let v = der.subarray(o, o + len);
    o += len;
    while (v.length > 0 && v[0] === 0) v = v.subarray(1); // sign-bit padding
    if (v.length > size) throw new Error('Invalid ECDSA signature');
    const out = new Uint8Array(size);
    out.set(v, size - v.length);
    return out;
  };
  const r = readInt();
  const s = readInt();
  const out = new Uint8Array(size * 2);
  out.set(r, 0);
  out.set(s, size);
  return out;
}

const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;

/**
 * KMS may return either form of an ECDSA signature on secp256k1; JOSE/SDK verifiers (noble) only
 * accept the canonical low-S one. s -> n - s is still a valid signature, so normalize.
 */
export function lowS(sig: Uint8Array): Uint8Array {
  const half = sig.length / 2;
  const s = BigInt('0x' + Buffer.from(sig.subarray(half)).toString('hex'));
  if (s <= SECP256K1_N / 2n) return sig;
  const out = new Uint8Array(sig);
  out.set(Buffer.from((SECP256K1_N - s).toString(16).padStart(half * 2, '0'), 'hex'), half);
  return out;
}

/** Maximum size of a RAW message accepted by KMS Sign. */
const KMS_RAW_LIMIT = 4096;

const hasOwn = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);

/** Static: a key that cannot sign (disabled, wrong usage) answers 501/error from handle() instead. */
export const CAPABILITIES = [
  { method: 'key/create', description: 'Link an existing asymmetric Amazon KMS key (SIGN_VERIFY)', params: KEY_CREATE_SCHEMA },
  { method: 'key/public', description: 'Public key as a JWK' },
  { method: 'sign/raw', description: 'Sign raw bytes (the key stays in Amazon KMS)' },
  { method: 'sign/json', description: 'Sign a JSON payload (Carmentis JSON signature object)', params: SIGN_JSON_SCHEMA },
] as const;

export function createPlugin(deps: PluginDeps) {
  const credentialsOf = (s: Secret): Credentials => ({
    accessKeyId: s.accessKeyId,
    secretAccessKey: s.secretAccessKey,
    sessionToken: s.sessionToken,
    region: s.region,
  });

  const asSecret = (value: unknown): Secret => {
    const s = value as Partial<Secret> | undefined;
    if (!s || !s.accessKeyId || !s.secretAccessKey || !s.region || !s.keyId || !s.algorithm || !hasOwn(ALGORITHMS, s.algorithm)) {
      throw new Error('Missing or invalid key secret');
    }
    return s as Secret;
  };

  /** Public key of the KMS key as a JWK, plus the resolved key ARN. */
  async function fetchPublicKey(client: KmsLike, keyId: string, algorithm: string): Promise<{ jwk: Jwk; arn: string; res: any }> {
    const res = await client.send(new GetPublicKeyCommand({ KeyId: keyId })).catch(fail);
    const jwk = createPublicKey({ key: Buffer.from(res.PublicKey), format: 'der', type: 'spki' }).export({ format: 'jwk' }) as Jwk;
    return { jwk: { ...jwk, alg: algorithm, use: 'sig', kid: res.KeyId }, arn: res.KeyId, res };
  }

  async function signRaw(client: KmsLike, secret: Secret, data: Uint8Array): Promise<Uint8Array> {
    const alg = ALGORITHMS[secret.algorithm];
    // KMS signs messages up to 4096 bytes itself (RAW); bigger ones are hashed here and sent as a DIGEST.
    const small = data.length <= KMS_RAW_LIMIT;
    const res = await client
      .send(
        new SignCommand({
          KeyId: secret.keyId,
          Message: small ? data : createHash(alg.hash).update(data).digest(),
          MessageType: small ? 'RAW' : 'DIGEST',
          SigningAlgorithm: alg.kms as never,
        }),
      )
      .catch(fail);
    if (!res.Signature) throw new Error('Amazon KMS returned no signature');
    const sig = new Uint8Array(res.Signature);
    if (!alg.ecSize) return sig;
    const p1363 = derToP1363(sig, alg.ecSize);
    return secret.algorithm === 'ES256K' ? lowS(p1363) : p1363;
  }

  /** Adapter letting the Carmentis SDK sign with a key that lives in KMS. */
  const kmsPrivateKey = (sign: (data: Uint8Array) => Promise<Uint8Array>, pub: JwkPublicSignatureKey): PrivateSignatureKey => ({
    sign,
    getPublicKey: async () => pub,
    getScheme: () => pub.getScheme(),
    getSignatureSchemeId: () => pub.getSignatureSchemeId(),
    getPrivateKeyAsBytes: () => {
      throw new Error('The private key lives in Amazon KMS');
    },
  });

  async function signJson(client: KmsLike, secret: Secret, params: Record<string, unknown>) {
    const context = { signedAt: Date.now(), ...(params.context as object) } as SignatureContext;
    if (!context.purpose) throw Object.assign(new Error('context.purpose is required'), { name: 'PluginInputError' });
    const { jwk } = await fetchPublicKey(client, secret.keyId, secret.algorithm);
    const pub = await JwkPublicSignatureKey.fromJwk(jwk as SignatureJwk);
    const sign = (data: Uint8Array) => signRaw(client, secret, data);

    if (params.signatureType === 'jws') {
      const payload = params.payload;
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw Object.assign(new Error('A "jws" payload must be a JSON object'), { name: 'PluginInputError' });
      const header = { alg: determineJwsAlgorithm(jwk as SignatureJwk), typ: 'JWT', context, ...deriveJwtClaimsFromSignatureContext(context) };
      const signingInput = `${utf8StringToBase64Url(JSON.stringify(header))}.${utf8StringToBase64Url(JSON.stringify(payload))}`;
      const signature = await sign(new TextEncoder().encode(signingInput));
      return {
        signatureType: 'jws',
        jws: `${signingInput}.${bytesToBase64Url(signature)}`,
        publicKey: await CryptoEncoderFactory.defaultStringSignatureEncoder().encodePublicKey(pub),
      };
    }
    return new JsonCanonicalUtf8Signer().sign(kmsPrivateKey(sign, pub), context, params.payload);
  }

  async function createKey(params: Record<string, unknown>) {
    const base: Credentials = {
      accessKeyId: String(params.accessKeyId),
      secretAccessKey: String(params.secretAccessKey),
      sessionToken: typeof params.sessionToken === 'string' && params.sessionToken ? params.sessionToken : undefined,
      region: String(params.region),
    };
    const client = deps.clientFactory(base);
    const res = await client.send(new GetPublicKeyCommand({ KeyId: String(params.keyId) })).catch(fail);

    if (res.KeyUsage !== 'SIGN_VERIFY') throw Object.assign(new Error(`The KMS key must have usage SIGN_VERIFY (found ${res.KeyUsage})`), { name: 'PluginInputError' });
    const candidates = BY_KEY_SPEC[res.KeySpec];
    if (!candidates) throw Object.assign(new Error(`Unsupported KMS key spec: ${res.KeySpec}`), { name: 'PluginInputError' });
    const allowed = candidates.filter((a) => (res.SigningAlgorithms ?? []).includes(ALGORITHMS[a].kms));
    const algorithm = typeof params.algorithm === 'string' ? params.algorithm : allowed[0];
    if (!algorithm || !allowed.includes(algorithm)) {
      throw Object.assign(new Error(`Algorithm ${params.algorithm ?? '(default)'} is not available for this KMS key (${res.KeySpec}); available: ${allowed.join(', ') || 'none'}`), { name: 'PluginInputError' });
    }
    const jwk = createPublicKey({ key: Buffer.from(res.PublicKey), format: 'der', type: 'spki' }).export({ format: 'jwk' }) as Jwk;
    const secret: Secret = { ...base, keyId: res.KeyId, algorithm };
    return { publicJwk: { ...jwk, alg: algorithm, use: 'sig', kid: res.KeyId }, secret };
  }

  return {
    capabilities: CAPABILITIES,

    async handle(method: string, input: { secret?: Record<string, unknown>; params?: Record<string, unknown>; data?: Uint8Array }): Promise<unknown> {
      if (method === 'key/create') return createKey(input.params ?? {});
      const secret = asSecret(input.secret);
      const client = deps.clientFactory(credentialsOf(secret));
      switch (method) {
        case 'key/public':
          return (await fetchPublicKey(client, secret.keyId, secret.algorithm)).jwk;
        case 'sign/raw':
          if (!input.data) throw Object.assign(new Error('Missing data'), { name: 'PluginInputError' });
          return signRaw(client, secret, input.data);
        case 'sign/json':
          return signJson(client, secret, input.params ?? {});
        default:
          throw unsupported(method);
      }
    },
  };
}
