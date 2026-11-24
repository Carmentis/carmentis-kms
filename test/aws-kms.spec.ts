import { constants, createHash, createPublicKey, generateKeyPairSync, sign as nodeSign, verify, type KeyObject } from 'node:crypto';
import { JsonSignatureParser, JsonSignatureVerifier, JwkPublicSignatureKey } from '@cmts-dev/carmentis-sdk-core';
import { createPlugin, derToP1363, lowS } from '../plugins-src/aws-kms/src/plugin';

type Spec = 'ECC_NIST_P256' | 'ECC_NIST_P384' | 'ECC_NIST_P521' | 'ECC_SECG_P256K1' | 'RSA_2048';
const CURVES: Record<string, string> = { ECC_NIST_P256: 'prime256v1', ECC_NIST_P384: 'secp384r1', ECC_NIST_P521: 'secp521r1', ECC_SECG_P256K1: 'secp256k1' };
const SIGNING_ALGS: Record<string, string[]> = {
  ECC_NIST_P256: ['ECDSA_SHA_256'],
  ECC_NIST_P384: ['ECDSA_SHA_384'],
  ECC_NIST_P521: ['ECDSA_SHA_512'],
  ECC_SECG_P256K1: ['ECDSA_SHA_256'],
  RSA_2048: ['RSASSA_PKCS1_V1_5_SHA_256', 'RSASSA_PKCS1_V1_5_SHA_384', 'RSASSA_PKCS1_V1_5_SHA_512', 'RSASSA_PSS_SHA_256', 'RSASSA_PSS_SHA_384', 'RSASSA_PSS_SHA_512'],
};

interface FakeKey {
  arn: string;
  spec: Spec;
  usage: string;
  enabled: boolean;
  priv: KeyObject;
  pub: KeyObject;
}

/** A KMS look-alike backed by node:crypto. Speaks the three commands the plugin uses. */
class FakeKms {
  keys = new Map<string, FakeKey>();
  /** DIGEST requests carry only a hash: the test registers the message to be able to sign it. */
  known = new Map<string, Buffer>();
  calls: { name: string; input: any }[] = [];

  add(id: string, spec: Spec, over: Partial<FakeKey> = {}): FakeKey {
    const { privateKey, publicKey } = spec === 'RSA_2048' ? generateKeyPairSync('rsa', { modulusLength: 2048 }) : generateKeyPairSync('ec', { namedCurve: CURVES[spec] });
    const key: FakeKey = { arn: `arn:aws:kms:eu-west-1:111122223333:key/${id}`, spec, usage: 'SIGN_VERIFY', enabled: true, priv: privateKey, pub: publicKey, ...over };
    this.keys.set(id, key);
    this.keys.set(`alias/${id}`, key);
    this.keys.set(key.arn, key);
    return key;
  }

  private find(keyId: string): FakeKey {
    const k = this.keys.get(keyId);
    if (!k) throw Object.assign(new Error('Key not found'), { name: 'NotFoundException' });
    return k;
  }

  async send(cmd: any): Promise<any> {
    const name = cmd.constructor.name as string;
    const input = cmd.input;
    this.calls.push({ name, input });
    const key = this.find(input.KeyId);
    switch (name) {
      case 'GetPublicKeyCommand':
        return { KeyId: key.arn, PublicKey: key.pub.export({ type: 'spki', format: 'der' }), KeySpec: key.spec, KeyUsage: key.usage, SigningAlgorithms: SIGNING_ALGS[key.spec] };
      case 'DescribeKeyCommand':
        return { KeyMetadata: { KeyId: key.arn, Enabled: key.enabled, KeyState: key.enabled ? 'Enabled' : 'Disabled', KeyUsage: key.usage, KeySpec: key.spec, SigningAlgorithms: SIGNING_ALGS[key.spec] } };
      case 'SignCommand': {
        if (!key.enabled) throw Object.assign(new Error('disabled'), { name: 'DisabledException' });
        const alg = input.SigningAlgorithm as string;
        const hash = `sha${/SHA_(\d+)/.exec(alg)![1]}`;
        const message = input.MessageType === 'RAW' ? Buffer.from(input.Message) : this.known.get(Buffer.from(input.Message).toString('hex'));
        if (!message) throw new Error('fake KMS: unknown digest, register the message first');
        const opts: any = { key: key.priv, dsaEncoding: 'der' };
        if (alg.startsWith('RSASSA_PSS')) Object.assign(opts, { padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_DIGEST });
        return { KeyId: key.arn, Signature: nodeSign(hash, message, opts), SigningAlgorithm: alg };
      }
      default:
        throw new Error(`fake KMS: unexpected ${name}`);
    }
  }
}

const creds = { accessKeyId: 'AKIAIOSFODNN7EXAMPLE', secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', region: 'eu-west-1' };

function setup() {
  const kms = new FakeKms();
  const plugin = createPlugin({ clientFactory: () => kms });
  const link = async (keyId: string, extra: Record<string, unknown> = {}) =>
    (await plugin.handle('key/create', { params: { ...creds, keyId, ...extra } })) as { publicJwk: Record<string, any>; secret: Record<string, any> };
  return { kms, plugin, link };
}

/** Verifies a raw signature the way a JOSE / node consumer would. */
function verifyRaw(jwk: Record<string, any>, msg: Buffer, sig: Uint8Array): boolean {
  const key = createPublicKey({ key: jwk as never, format: 'jwk' });
  const hash = `sha${/(\d{3})/.exec(jwk.alg)![1]}`;
  if (jwk.alg.startsWith('ES')) return verify(hash, msg, { key, dsaEncoding: 'ieee-p1363' }, sig);
  if (jwk.alg.startsWith('PS')) return verify(hash, msg, { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: constants.RSA_PSS_SALTLEN_DIGEST }, sig);
  return verify(hash, msg, key, sig);
}

describe('Amazon KMS plugin (fake KMS client)', () => {
  it('declares its capabilities statically, key/create with its schema (secrets marked as password)', async () => {
    const { plugin } = setup();
    const caps = plugin.capabilities as unknown as any[];
    expect(caps.map((c) => c.method)).toEqual(['key/create', 'key/public', 'sign/raw', 'sign/json']);
    expect(caps[3].params.properties.signatureType.enum).toEqual(['json-canonical+utf8', 'jws']);
    expect(caps[0].params.required).toEqual(['accessKeyId', 'secretAccessKey', 'region', 'keyId']);
    expect(caps[0].params.properties.secretAccessKey.format).toBe('password');
  });

  it.each([
    ['ECC_NIST_P256', 'ES256', 'P-256'],
    ['ECC_NIST_P384', 'ES384', 'P-384'],
    ['ECC_NIST_P521', 'ES512', 'P-521'],
    ['ECC_SECG_P256K1', 'ES256K', 'secp256k1'],
    ['RSA_2048', 'RS256', undefined],
  ] as const)('links a %s key and signs raw data (%s)', async (spec, alg, crv) => {
    const { kms, plugin, link } = setup();
    kms.add('k1', spec);
    const { publicJwk, secret } = await link('alias/k1');
    expect(publicJwk).toMatchObject({ alg, use: 'sig', kid: 'arn:aws:kms:eu-west-1:111122223333:key/k1' });
    if (crv) expect(publicJwk.crv).toBe(crv);
    expect(publicJwk.d).toBeUndefined();
    expect(secret).toMatchObject({ ...creds, keyId: 'arn:aws:kms:eu-west-1:111122223333:key/k1', algorithm: alg }); // alias resolved to the ARN

    const msg = Buffer.from('hello kms');
    const sig = (await plugin.handle('sign/raw', { secret, data: new Uint8Array(msg) })) as Uint8Array;
    expect(verifyRaw(publicJwk, msg, sig)).toBe(true);
    if (alg.startsWith('ES')) expect(sig.length).toBe(alg === 'ES384' ? 96 : alg === 'ES512' ? 132 : 64); // r||s, not DER
    expect(await plugin.handle('key/public', { secret })).toEqual(publicJwk);
  });

  it('honors an RSA algorithm (PS256) and rejects one the key cannot do', async () => {
    const { kms, plugin, link } = setup();
    kms.add('rsa', 'RSA_2048');
    kms.add('ec', 'ECC_NIST_P256');
    const { publicJwk, secret } = await link('rsa', { algorithm: 'PS256' });
    expect(publicJwk.alg).toBe('PS256');
    const msg = Buffer.from('pss');
    expect(verifyRaw(publicJwk, msg, (await plugin.handle('sign/raw', { secret, data: new Uint8Array(msg) })) as Uint8Array)).toBe(true);
    await expect(link('ec', { algorithm: 'RS256' })).rejects.toThrow(/not available/);
  });

  it('signs big messages as a digest (no 4096-byte limit)', async () => {
    const { kms, plugin, link } = setup();
    kms.add('k', 'ECC_NIST_P256');
    const { publicJwk, secret } = await link('k');
    const big = Buffer.alloc(10_000, 7);
    kms.known.set(createHash('sha256').update(big).digest('hex'), big);
    const sig = (await plugin.handle('sign/raw', { secret, data: new Uint8Array(big) })) as Uint8Array;
    expect(verifyRaw(publicJwk, big, sig)).toBe(true);
    expect(kms.calls.filter((c) => c.name === 'SignCommand').pop()!.input.MessageType).toBe('DIGEST');
    await plugin.handle('sign/raw', { secret, data: new Uint8Array(Buffer.from('small')) });
    expect(kms.calls.filter((c) => c.name === 'SignCommand').pop()!.input.MessageType).toBe('RAW');
  });

  it('refuses keys that cannot sign, and unknown keys, without leaking credentials', async () => {
    const { kms, link } = setup();
    kms.add('enc', 'RSA_2048', { usage: 'ENCRYPT_DECRYPT' });
    await expect(link('enc')).rejects.toThrow(/SIGN_VERIFY/);
    const err = await link('missing').catch((e) => e);
    expect(err.message).toMatch(/not found/);
    expect(err.message).not.toContain(creds.secretAccessKey);
  });

  it('has static capabilities: a disabled key answers from handle(), not from a changed list', async () => {
    const { kms, plugin, link } = setup();
    const key = kms.add('k', 'ECC_NIST_P256');
    const { secret } = await link('k');
    const before = JSON.stringify(plugin.capabilities);
    key.enabled = false; // disabled in AWS
    expect(JSON.stringify(plugin.capabilities)).toBe(before);
    await expect(plugin.handle('sign/raw', { secret, data: new Uint8Array(1) })).rejects.toThrow();
    expect((await plugin.handle('key/public', { secret })) as any).toMatchObject({ kty: 'EC' });
  });

  it('never returns the secret and reports unsupported methods', async () => {
    const { kms, plugin, link } = setup();
    kms.add('k', 'ECC_NIST_P256');
    const { publicJwk, secret } = await link('k');
    const outputs = JSON.stringify([publicJwk, plugin.capabilities, await plugin.handle('key/public', { secret })]);
    expect(outputs).not.toContain(creds.secretAccessKey);
    await expect(plugin.handle('cert/csr', { secret, params: {} })).rejects.toMatchObject({ code: 'UNSUPPORTED' });
    await expect(plugin.handle('sign/raw', { secret: { ...secret, algorithm: 'nope' }, data: new Uint8Array(1) })).rejects.toThrow(/invalid key secret/);
  });

  describe('sign/json (verified with the Carmentis SDK)', () => {
    const payload = { hello: 'world', n: 1, nested: { a: [1, 2, 3] } };
    const check = async (jwk: Record<string, any>, signature: unknown, withPayload: unknown) => {
      const pk = await JwkPublicSignatureKey.fromJwk(jwk as never);
      try {
        return (await new JsonSignatureVerifier().setPayload(withPayload).verify(pk, JsonSignatureParser.parse(signature))).verified === true;
      } catch {
        return false;
      }
    };

    it.each([
      ['ECC_NIST_P256', undefined],
      ['ECC_SECG_P256K1', undefined],
      ['RSA_2048', 'PS256'],
    ] as const)('canonical and JWS signatures for %s', async (spec, algorithm) => {
      const { kms, plugin, link } = setup();
      kms.add('k', spec);
      const { publicJwk, secret } = await link('k', algorithm ? { algorithm } : {});
      for (const signatureType of ['json-canonical+utf8', 'jws'] as const) {
        const out = await plugin.handle('sign/json', { secret, params: { payload, context: { purpose: 'unit-test' }, signatureType } });
        expect((out as any).signatureType).toBe(signatureType);
        expect(await check(publicJwk, out, payload)).toBe(true);
        // The signature object carries its payload: tampering with it must break verification.
        const tampered =
          signatureType === 'jws'
            ? { ...(out as any), jws: (out as any).jws.split('.').map((part: string, i: number) => (i === 1 ? Buffer.from(JSON.stringify({ ...payload, n: 2 })).toString('base64url') : part)).join('.') }
            : { ...(out as any), payload: { ...payload, n: 2 } };
        expect(await check(publicJwk, tampered, payload)).toBe(false);
      }
    });

    it('requires a purpose and an object payload for JWS', async () => {
      const { kms, plugin, link } = setup();
      kms.add('k', 'ECC_NIST_P256');
      const { secret } = await link('k');
      await expect(plugin.handle('sign/json', { secret, params: { payload, context: {} } })).rejects.toThrow(/purpose/);
      await expect(plugin.handle('sign/json', { secret, params: { payload: [1], context: { purpose: 'x' }, signatureType: 'jws' } })).rejects.toThrow(/object/);
    });
  });

  it('normalizes secp256k1 signatures to low-S (KMS may return either form; SDK verifiers reject high-S)', async () => {
    const { kms, plugin, link } = setup();
    kms.add('k', 'ECC_SECG_P256K1');
    const { publicJwk, secret } = await link('k');
    const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
    for (let i = 0; i < 40; i++) {
      const msg = Buffer.from(`m${i}`);
      const sig = (await plugin.handle('sign/raw', { secret, data: new Uint8Array(msg) })) as Uint8Array;
      expect(BigInt('0x' + Buffer.from(sig.subarray(32)).toString('hex')) <= N / 2n).toBe(true);
      expect(verifyRaw(publicJwk, msg, sig)).toBe(true);
    }
    const high = new Uint8Array(64);
    high[31] = 1;
    high.set(Buffer.from((N - 1n).toString(16).padStart(64, '0'), 'hex'), 32); // s = n - 1
    expect(lowS(high)[63]).toBe(1); // -> s = 1
  });

  describe('derToP1363', () => {
    it('converts DER signatures of every shape (short r/s, sign-bit padding) for P-256 and P-521', () => {
      for (const [curve, size] of [['prime256v1', 32], ['secp521r1', 66]] as const) {
        const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: curve });
        const msg = Buffer.from('shapes');
        for (let i = 0; i < 400; i++) {
          const der = nodeSign('sha256', msg, { key: privateKey, dsaEncoding: 'der' });
          expect(verify('sha256', msg, { key: publicKey, dsaEncoding: 'ieee-p1363' }, derToP1363(der, size))).toBe(true);
        }
      }
    });

    it('left-pads tiny integers and rejects garbage', () => {
      const der = Uint8Array.from([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02]); // r = 1, s = 2
      const out = derToP1363(der, 32);
      expect(out.length).toBe(64);
      expect([out[31], out[63]]).toEqual([1, 2]);
      expect(() => derToP1363(Uint8Array.from([1, 2, 3]), 32)).toThrow();
    });
  });
});
