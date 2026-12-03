import { generateKeyPairSync, createPrivateKey, createPublicKey, randomBytes, sign, webcrypto, type KeyObject } from 'node:crypto';
import { BadRequestException, NotImplementedException } from '@nestjs/common';
import Ajv2020 from 'ajv/dist/2020';
import { JsonCanonicalUtf8Signer, JwkPrivateSignatureKey, JwsSigner, type SignatureContext, type SignatureJwk } from '@cmts-dev/carmentis-sdk-core';
import {
  BasicConstraintsExtension,
  KeyUsageFlags,
  KeyUsagesExtension,
  Pkcs10CertificateRequestGenerator,
  SubjectAlternativeNameExtension,
  X509CertificateGenerator,
  type Extension,
} from '@peculiar/x509';
import {
  PLUGIN_METHODS,
  type Capability,
  type CreatedKey,
  type HandleInput,
  type JsonSchema,
  type PluginDescriptor,
  type Secret,
  type SigningPlugin,
} from './plugin-api';

export const LOCAL_PLUGIN_ID = 'local';

const ML_DSA = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const;
const ALGORITHMS = ['ES256', 'ES384', 'EdDSA', ...ML_DSA] as const;
type Algorithm = (typeof ALGORITHMS)[number];
const isMlDsa = (alg: unknown): boolean => (ML_DSA as readonly unknown[]).includes(alg);

export const LOCAL_PLUGIN_DESCRIPTOR: PluginDescriptor = {
  id: LOCAL_PLUGIN_ID,
  name: 'Local keys',
  description: 'Generates keys on the server; private keys are stored encrypted in the database.',
  version: '2.0.0',
  builtin: true,
  icon: '/img/carmentis-logo.png', // static asset (public/img)
};

const CERT_PARAMS: JsonSchema = {
  type: 'object',
  properties: {
    subject: { type: 'string', minLength: 1, maxLength: 500, description: 'Distinguished name, e.g. "CN=My key, O=Acme"' },
    san: { type: 'array', items: { type: 'string', minLength: 1, maxLength: 253 }, maxItems: 20, description: 'DNS names (subject alternative names)' },
  },
  required: ['subject'],
  additionalProperties: false,
};

const CAPABILITIES: Capability[] = [
  {
    method: PLUGIN_METHODS.keyCreate,
    description: 'Generate a key pair on the server',
    params: {
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      type: 'object',
      properties: {
        algorithm: { type: 'string', enum: [...ALGORITHMS], default: 'ES256', description: 'Signature algorithm of the generated key' },
      },
      additionalProperties: false,
    },
  },
  { method: PLUGIN_METHODS.keyPublic, description: 'Public key as a JWK' },
  { method: PLUGIN_METHODS.signRaw, description: 'Sign raw bytes' },
  {
    method: PLUGIN_METHODS.signJson,
    description: 'Sign a JSON payload (Carmentis JSON signature object)',
    params: {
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
    },
  },
  {
    method: PLUGIN_METHODS.certCreateSelfSigned,
    description: 'Generate a self-signed X.509 certificate for this key',
    params: {
      ...CERT_PARAMS,
      properties: { ...(CERT_PARAMS.properties as object), validityDays: { type: 'integer', minimum: 1, maximum: 3650, default: 365 } },
    },
  },
  { method: PLUGIN_METHODS.certCsr, description: 'Generate a PKCS#10 certificate signing request signed by this key', params: CERT_PARAMS },
];

const ajv = new Ajv2020({ allErrors: true, strict: false, useDefaults: true });
const validators = new Map(CAPABILITIES.filter((c) => c.params).map((c) => [c.method, ajv.compile(c.params!)]));

const unsupported = (method: string) => new NotImplementedException(`The "local" plugin does not support ${method}`);

/** Built-in plugin: creates and manages keys locally. */
export class LocalPlugin implements SigningPlugin {
  readonly capabilities: readonly Capability[] = CAPABILITIES;

  async handle(method: string, input: HandleInput): Promise<unknown> {
    const validate = validators.get(method);
    if (validate) {
      input = { ...input, params: structuredClone(input.params ?? {}) };
      if (!validate(input.params)) throw new BadRequestException(`Invalid parameters for ${method}: ${ajv.errorsText(validate.errors)}`);
    }
    switch (method) {
      case PLUGIN_METHODS.keyCreate:
        return this.createKey(input.params ?? {});
      case PLUGIN_METHODS.keyPublic:
        return this.publicJwk(this.need(input));
      case PLUGIN_METHODS.signRaw:
        if (!input.data) throw new BadRequestException('Missing data');
        return this.signRaw(this.need(input), input.data);
      case PLUGIN_METHODS.signJson:
        return this.signJson(this.need(input), input.params ?? {});
      case PLUGIN_METHODS.certCreateSelfSigned:
        return this.selfSigned(this.need(input), input.params ?? {});
      case PLUGIN_METHODS.certCsr:
        return this.csr(this.need(input), input.params ?? {});
      default:
        throw unsupported(method);
    }
  }

  // ---------- keys ----------

  private createKey(params: Record<string, unknown>): CreatedKey {
    const algorithm = (params.algorithm ?? 'ES256') as Algorithm;
    const { publicKey, privateKey } = isMlDsa(algorithm)
      ? // ML-DSA is missing from the installed @types/node typings.
        (generateKeyPairSync as (type: string) => { publicKey: KeyObject; privateKey: KeyObject })(algorithm.toLowerCase())
      : algorithm === 'EdDSA'
        ? generateKeyPairSync('ed25519')
        : generateKeyPairSync('ec', { namedCurve: algorithm === 'ES256' ? 'P-256' : 'P-384' });
    const privateJwk = { ...privateKey.export({ format: 'jwk' }), alg: algorithm, use: 'sig' };
    return { publicJwk: { ...publicKey.export({ format: 'jwk' }), alg: algorithm, use: 'sig' }, secret: privateJwk };
  }

  private publicJwk(secret: Secret) {
    return { ...createPublicKey(this.privateKey(secret)).export({ format: 'jwk' }), alg: secret.alg, use: 'sig' };
  }

  private signRaw(secret: Secret, data: Uint8Array): Uint8Array {
    const key = this.privateKey(secret);
    switch (secret.alg) {
      case 'ES256':
        return sign('sha256', data, { key, dsaEncoding: 'ieee-p1363' });
      case 'ES384':
        return sign('sha384', data, { key, dsaEncoding: 'ieee-p1363' });
      case 'EdDSA':
      case 'ML-DSA-44':
      case 'ML-DSA-65':
      case 'ML-DSA-87':
        return sign(null, data, key);
      default:
        throw new BadRequestException('Unsupported algorithm');
    }
  }

  // ---------- JSON signatures (Carmentis SDK) ----------

  private async signJson(secret: Secret, params: Record<string, unknown>) {
    const context = { signedAt: Date.now(), ...(params.context as object) } as SignatureContext;
    if (!context.purpose) throw new BadRequestException('context.purpose is required');
    const type = (params.signatureType ?? 'json-canonical+utf8') as string;
    // The SDK names the Ed25519 JWK algorithm "Ed25519".
    const jwk = { ...secret, alg: secret.alg === 'EdDSA' ? 'Ed25519' : secret.alg } as unknown as SignatureJwk;
    const sk = await JwkPrivateSignatureKey.fromJwk(jwk);
    if (type === 'jws') {
      const payload = params.payload;
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new BadRequestException('A "jws" payload must be a JSON object');
      return new JwsSigner().sign(sk, context, payload as Record<string, unknown>);
    }
    return new JsonCanonicalUtf8Signer().sign(sk, context, params.payload);
  }

  // ---------- X.509 ----------

  private async selfSigned(secret: Secret, params: Record<string, unknown>) {
    const keys = await this.cryptoKeys(secret);
    const days = typeof params.validityDays === 'number' ? params.validityDays : 365;
    const now = new Date();
    const cert = await X509CertificateGenerator.createSelfSigned({
      serialNumber: this.serial(),
      name: String(params.subject),
      notBefore: new Date(now.getTime() - 60_000),
      notAfter: new Date(now.getTime() + days * 86_400_000),
      signingAlgorithm: keys.signing,
      keys: { privateKey: keys.privateKey, publicKey: keys.publicKey },
      extensions: [
        new BasicConstraintsExtension(false, undefined, true),
        new KeyUsagesExtension(KeyUsageFlags.digitalSignature, true),
        ...this.san(params.san),
      ],
    });
    return { chain: [cert.toString('pem')] };
  }

  private async csr(secret: Secret, params: Record<string, unknown>) {
    const keys = await this.cryptoKeys(secret);
    const req = await Pkcs10CertificateRequestGenerator.create({
      name: String(params.subject),
      signingAlgorithm: keys.signing,
      keys: { privateKey: keys.privateKey, publicKey: keys.publicKey },
      extensions: this.san(params.san),
    });
    return { csr: req.toString('pem') };
  }

  private san(value: unknown): Extension[] {
    const names = Array.isArray(value) ? (value as string[]) : [];
    return names.length ? [new SubjectAlternativeNameExtension(names.map((v) => ({ type: 'dns' as const, value: v })))] : [];
  }

  private serial(): string {
    const b = randomBytes(16);
    b[0] &= 0x7f; // positive integer
    if (b[0] === 0) b[0] = 1;
    return b.toString('hex');
  }

  private async cryptoKeys(secret: Secret) {
    if (isMlDsa(secret.alg)) throw new NotImplementedException(`X.509 certificates are not supported for ${String(secret.alg)} keys`);
    const subtle = webcrypto.subtle;
    const { d: _d, ...pub } = secret as Record<string, unknown>;
    const ec = (curve: string, hash: string) => ({
      import: { name: 'ECDSA', namedCurve: curve } as const,
      signing: { name: 'ECDSA', hash } as const,
    });
    const algo =
      secret.alg === 'ES256' ? ec('P-256', 'SHA-256') : secret.alg === 'ES384' ? ec('P-384', 'SHA-384') : { import: { name: 'Ed25519' } as const, signing: { name: 'Ed25519' } as const };
    const privateKey = await subtle.importKey('jwk', secret as never, algo.import, false, ['sign']);
    const publicKey = await subtle.importKey('jwk', pub as never, algo.import, true, ['verify']);
    return { privateKey, publicKey, signing: algo.signing };
  }

  private need(input: HandleInput): Secret {
    if (!input.secret) throw new BadRequestException('Missing key secret');
    return input.secret;
  }

  private privateKey(secret: Secret): KeyObject {
    return createPrivateKey({ key: secret as never, format: 'jwk' });
  }
}
