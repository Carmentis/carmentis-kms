import { createPrivateKey, createPublicKey, generateKeyPairSync, sign } from 'node:crypto';

// Reference plugin (new contract: capabilities() + handle()). For an external KMS, `secret` would
// instead hold the access configuration (endpoint, API key, key id) and handle() would call the
// service. A plugin only declares what it can do; undeclared methods answer UNSUPPORTED (HTTP 501).
const HASH = { 'P-256': 'sha256', 'P-384': 'sha384' };
const ALG = { 'P-256': 'ES256', 'P-384': 'ES384' };

const unsupported = (method) => Object.assign(new Error(`example-ec does not support ${method}`), { code: 'UNSUPPORTED' });

export default {
  capabilities(secret) {
    const caps = [
      { method: 'key/public' },
      { method: 'sign/raw', description: 'ECDSA signature (IEEE P1363)' },
    ];
    // Key creation is a plugin-level feature: offered only when no existing key is queried.
    if (!secret) {
      caps.unshift({
        method: 'key/create',
        params: {
          type: 'object',
          properties: { curve: { type: 'string', enum: ['P-256', 'P-384'], default: 'P-256' } },
          additionalProperties: false,
        },
      });
    }
    return caps;
  },

  handle(method, { secret, params, data }) {
    switch (method) {
      case 'key/create': {
        const curve = params?.curve ?? 'P-256';
        if (!ALG[curve]) throw new Error('Unsupported curve');
        const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: curve });
        return {
          publicJwk: { ...publicKey.export({ format: 'jwk' }), alg: ALG[curve], use: 'sig' },
          secret: privateKey.export({ format: 'jwk' }),
        };
      }
      case 'key/public':
        return { ...createPublicKey(createPrivateKey({ key: secret, format: 'jwk' })).export({ format: 'jwk' }), alg: ALG[secret.crv], use: 'sig' };
      case 'sign/raw':
        return sign(HASH[secret.crv], data, { key: createPrivateKey({ key: secret, format: 'jwk' }), dsaEncoding: 'ieee-p1363' });
      default:
        throw unsupported(method);
    }
  },
};
