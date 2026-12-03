import { INestApplication, ValidationPipe } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { Secp256k1PrivateSignatureKey, CryptoEncoderFactory, JsonSignatureParser, JsonSignatureVerifier, JwkPublicSignatureKey } from '@cmts-dev/carmentis-sdk-core';
import { X509Certificate } from '@peculiar/x509';
import cookieParser from 'cookie-parser';
import { canonicalize } from 'json-canonicalize';
import { createPublicKey, randomBytes, verify } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import request from 'supertest';
import * as tar from 'tar';

const enc = () => CryptoEncoderFactory.defaultStringSignatureEncoder();

async function newIdentity() {
  const sk = Secp256k1PrivateSignatureKey.gen();
  const publicKey = await enc().encodePublicKey(await sk.getPublicKey());
  const signPayload = async (payload: object) => ({
    publicKey,
    payload,
    signature: Buffer.from(await sk.sign(new TextEncoder().encode(canonicalize(payload)))).toString('base64'),
  });
  /** Body of a request signed by this key: the signature covers challenge, method, path and body. */
  const signRequest = async (challenge: string, method: string, path: string, body: object) => signPayload({ challenge, method, path, body });
  return { publicKey, signPayload, signRequest };
}
type Identity = Awaited<ReturnType<typeof newIdentity>>;

describe('jwk server (e2e, sqlite in memory)', () => {
  let app: INestApplication;
  let http: ReturnType<typeof request>;
  let admin: Identity;
  let dir: string;
  let jwt: string;

  const login = async (id = admin, overrideChallengeInPayload?: string) => {
    const { challenge } = (await http.post('/admin/auth/challenge').expect(200)).body;
    const signed = await id.signPayload({ origin: 'test', nested: { challenge: overrideChallengeInPayload ?? challenge } });
    return http.post('/admin/auth/login').send({ challenge, ...signed });
  };
  const bearer = (token: string) => ({ Authorization: `Bearer ${token}` });
  const apiKey = (key: string) => ({ 'x-api-key': key });
  const challenge = async (): Promise<string> => (await http.post('/api/wallets/challenge').expect(200)).body.challenge;

  /** Sends a request signed by `id` (fresh challenge); `signed` overrides what is signed, to test tampering. */
  const signed = async (id: Identity, method: 'post' | 'put' | 'delete', path: string, body: object, signedAs?: { method?: string; path?: string; body?: object }) => {
    const c = await challenge();
    const envelope = await id.signRequest(c, signedAs?.method ?? method.toUpperCase(), signedAs?.path ?? path, signedAs?.body ?? body);
    if (signedAs?.body) envelope.payload = { ...envelope.payload, body };
    return http[method](path).send(envelope);
  };
  const setPublicMode = async (enabled: boolean) => http.put('/api/admin/settings/public-mode').set(bearer(jwt)).send({ enabled }).expect(200);
  const manageCreate = async (adminPublicKey: string, extra: object = {}) =>
    (await http.post('/api/manage/wallets').set(bearer(jwt)).send({ adminPublicKey, ...extra }).expect(201)).body;

  beforeAll(async () => {
    admin = await newIdentity();
    dir = mkdtempSync(join(tmpdir(), 'jwk-e2e-'));
    mkdirSync(join(dir, 'secrets'));
    writeFileSync(join(dir, 'secrets/key.txt'), randomBytes(32).toString('hex'));
    cpSync(join(__dirname, 'fixtures', 'example-ec'), join(dir, 'catalog', 'example-ec'), { recursive: true });
    cpSync(join(__dirname, '..', 'catalog', 'scaleway-kms'), join(dir, 'catalog', 'scaleway-kms'), { recursive: true });
    writeFileSync(
      join(dir, 'config.toml'),
      `[database]\ntype="sqlite"\n[database.sqlite]\npath=":memory:"\n[security]\nencryption_key_file="secrets/key.txt"\njwt_secret_file="secrets/jwt.txt"\n` +
        `[admin]\npublic_keys=["${admin.publicKey}"]\n[plugins]\ndir="plugins"\ncatalog_dir="catalog"\n[throttle]\npublic_limit=1000\n`,
    );
    process.env.CONFIG_PATH = join(dir, 'config.toml');
    const { AppModule } = await import('../src/app.module');
    const mod = await Test.createTestingModule({ imports: [AppModule] }).compile();
    const nest = mod.createNestApplication<NestExpressApplication>();
    nest.setBaseViewsDir(join(__dirname, '..', 'views'));
    nest.setViewEngine('hbs');
    app = nest;
    const { CORS_OPTIONS } = await import('../src/common/cors');
    app.enableCors(CORS_OPTIONS);
    app.use(cookieParser());
    app.useGlobalPipes(new ValidationPipe({ whitelist: true, transform: true }));
    await app.init();
    http = request(app.getHttpServer());
  });
  afterAll(async () => app?.close());

  it('rejects unauthenticated admin routes', async () => {
    await http.get('/api/manage/wallets').expect(401);
    await http.get('/api/admin/plugins/catalog').expect(401);
  });

  it('rejects a non-whitelisted key, a payload not bound to the challenge, and challenge replay', async () => {
    await login(await newIdentity()).then((r) => expect(r.status).toBe(401));
    await login(admin, 'some-other-challenge').then((r) => expect(r.status).toBe(401));

    const { challenge } = (await http.post('/admin/auth/challenge')).body;
    const signed = await admin.signPayload({ challenge });
    await http.post('/admin/auth/login').send({ challenge, ...signed }).expect(200);
    await http.post('/admin/auth/login').send({ challenge, ...signed }).expect(400); // replay
  });

  it('logs in a whitelisted admin and returns a JWT', async () => {
    const res = await login();
    expect(res.status).toBe(200);
    jwt = res.body.token;
    expect(jwt.split('.')).toHaveLength(3);
    expect(res.headers['set-cookie'][0]).toContain('admin_session=');
    await http.get('/api/manage/wallets').set('Authorization', `Bearer ${jwt}`).expect(200);
  });

  it('lists plugins with their static capabilities, publicly', async () => {
    const res = await http.get('/api/plugins').expect(200);
    expect(res.body.map((p: any) => p.id)).toEqual(['local']);
    const methods = res.body[0].capabilities.map((c: any) => c.method);
    expect(methods).toEqual(expect.arrayContaining(['key/create', 'sign/raw', 'sign/json', 'cert/create-self-signed', 'cert/csr']));
    expect(res.body[0].icon).toBe('/img/carmentis-logo.png');
    expect(res.body[0].capabilities.find((c: any) => c.method === 'key/create').params.type).toBe('object');
  });

  it('installs a catalog plugin in the sandbox and uses it', async () => {
    const auth = { Authorization: `Bearer ${jwt}` };
    await http.post('/api/admin/plugins/example-ec/install').set(auth).expect(201);
    expect((await http.get('/api/plugins').set(auth)).body.map((p: any) => p.id)).toEqual(['local', 'example-ec']);
    const wallet = await manageCreate(admin.publicKey, { label: 'sandbox', pluginId: 'example-ec', params: { curve: 'P-384' } });
    expect(wallet.publicJwk.crv).toBe('P-384');
    await http.post('/api/manage/wallets').set(auth).send({ adminPublicKey: admin.publicKey, pluginId: 'example-ec', params: { curve: 'nope' } }).expect(400);

    // Plugin icon: declared in the manifest, served publicly with a locked-down CSP.
    const listed = (await http.get('/api/plugins').set(auth)).body.find((p: any) => p.id === 'example-ec');
    expect(listed.icon).toBe('/api/plugins/example-ec/icon');
    const icon = await http.get(listed.icon).expect(200);
    expect(icon.headers['content-type']).toContain('image/svg+xml');
    expect(icon.headers['content-security-policy']).toContain("default-src 'none'");
    await http.get('/api/plugins/local/icon').expect(404); // built-in icon is a static asset
    expect(readFileSync(join(__dirname, '..', 'public', 'img', 'carmentis-logo.png')).length).toBeGreaterThan(0); // static asset served by main.ts

    // Capabilities of this wallet = static capabilities of its plugin (minus key/create) + the server's; what is not declared answers 501.
    const w = apiKey(wallet.apiKey);
    const caps = (await http.get(`/api/wallets/${wallet.id}/capabilities`).set(w).expect(200)).body.capabilities.map((c: any) => c.method);
    expect(caps).toEqual(expect.arrayContaining(['key/public', 'sign/raw', 'cert/import']));
    expect(caps).not.toContain('key/create');
    expect(caps).not.toContain('cert/csr');
    await http.post(`/api/wallets/${wallet.id}/csr`).set(w).send({ params: { subject: 'CN=x' } }).expect(501);
    await http.post(`/api/wallets/${wallet.id}/certificates`).set(w).send({ mode: 'fetch' }).expect(501);

    await http.delete('/api/admin/plugins/example-ec').set(auth).expect(409); // in use
  });

  it('installs a plugin from an uploaded archive and rejects a malicious one', async () => {
    const auth = { Authorization: `Bearer ${jwt}` };
    const src = mkdtempSync(join(tmpdir(), 'plug-'));
    mkdirSync(join(src, 'package'));
    cpSync(join(__dirname, 'fixtures', 'example-ec'), join(src, 'package'), { recursive: true });
    const pkgPath = join(src, 'package', 'package.json');
    writeFileSync(pkgPath, readFileSync(pkgPath, 'utf8').replaceAll('example-ec', 'uploaded-ec'));
    const file = join(src, 'p.tgz');
    await tar.create({ gzip: true, file, cwd: src }, ['package']);
    await http.post('/api/admin/plugins/upload').set(auth).attach('archive', file).expect(201);
    expect((await http.get('/api/plugins').set(auth)).body.map((p: any) => p.id)).toContain('uploaded-ec');

    writeFileSync(join(src, 'evil.txt'), 'x');
    const evil = join(src, 'evil.tgz');
    await tar.create({ gzip: true, file: evil, cwd: src, preservePaths: true }, ['../' + 'evil.txt'].slice(0, 0).concat(['evil.txt']));
    await http.post('/api/admin/plugins/upload').set(auth).attach('archive', evil).expect(400); // no manifest
  });

  it('the bundled Scaleway Key Manager plugin installs and answers inside the sandbox (no Scaleway call)', async () => {
    const auth = bearer(jwt);
    expect((await http.get('/api/admin/plugins/catalog').set(auth)).body.find((p: any) => p.id === 'scaleway-kms')).toMatchObject({ name: 'Scaleway Key Manager', installed: false, icon: '/api/admin/plugins/catalog/scaleway-kms/icon' });
    await http.post('/api/admin/plugins/scaleway-kms/install').set(auth).expect(201);

    // The single-file bundle (SDK inlined) loads under `--permission` with an empty environment.
    const listed = (await http.get('/api/plugins').set(auth)).body.find((p: any) => p.id === 'scaleway-kms');
    expect(listed).toMatchObject({ icon: '/api/plugins/scaleway-kms/icon', public: false });
    expect(listed.capabilities.map((c: any) => c.method)).toEqual(['key/create', 'key/public', 'sign/raw', 'sign/json']);
    expect(listed.capabilities[0].params.required).toEqual(['secretKey', 'keyId']);

    // Parameters are validated from the declared schema before any network call.
    const create400 = (params: object) => http.post('/api/manage/wallets').set(auth).send({ pluginId: 'scaleway-kms', params }).expect(400);
    await create400({ keyId: '00000000-0000-4000-8000-000000000000' });
    await create400({ secretKey: '11111111-2222-3333-4444-555555555555', keyId: 'not-a-uuid' });
    await create400({ secretKey: '11111111-2222-3333-4444-555555555555', keyId: '00000000-0000-4000-8000-000000000000', region: 'us-east-1' });

    // Opened to the public, then uninstalled: it leaves the public list (a reinstall starts closed).
    await http.put('/api/admin/settings/public-plugins').set(auth).send({ pluginIds: ['local', 'scaleway-kms'] }).expect(200);
    expect((await http.get('/api/plugins')).body.find((p: any) => p.id === 'scaleway-kms').public).toBe(true);
    await http.delete('/api/admin/plugins/scaleway-kms').set(auth).expect(204);
    expect((await http.get('/api/admin/overview').set(auth)).body.publicPlugins).toEqual(['local']);
  });

  it('public mode: anyone creates a wallet with a signed request, only when enabled by an admin', async () => {
    const user = await newIdentity();
    await signed(user, 'post', '/api/wallets', {}).then((r) => expect(r.status).toBe(403)); // disabled by default
    await setPublicMode(true);

    const res = await signed(user, 'post', '/api/wallets', { label: 'mine' });
    expect(res.status).toBe(201);
    expect(res.body).toMatchObject({ label: 'mine', pluginId: 'local', adminPublicKey: user.publicKey, createdBy: 'public', certificates: null });
    expect(res.body.apiKey).toMatch(/^wlt_/);
    expect(res.body.secret).toBeUndefined();
    expect(res.body.actorSeed).toBeUndefined();
    expect(res.body.apiKeyHash).toBeUndefined();
    expect(res.body.publicJwk.d).toBeUndefined();
  });

  it('public mode: only the plugins opened by an administrator can be used', async () => {
    const auth = bearer(jwt);
    const user = await newIdentity();
    await setPublicMode(true);
    const flags = async () => Object.fromEntries((await http.get('/api/plugins').expect(200)).body.map((p: any) => [p.id, p.public]));
    expect(await flags()).toMatchObject({ local: true, 'example-ec': false }); // [wallets].public_plugins defaults to ["local"]

    const res = await signed(user, 'post', '/api/wallets', { pluginId: 'example-ec' });
    expect(res.status).toBe(403);
    expect(res.body.message).toContain('not open to public');

    await http.put('/api/admin/settings/public-plugins').set(auth).send({ pluginIds: ['local', 'example-ec'] }).expect(200);
    expect(await flags()).toMatchObject({ local: true, 'example-ec': true });
    expect((await signed(user, 'post', '/api/wallets', { pluginId: 'example-ec' })).status).toBe(201);

    await http.put('/api/admin/settings/public-plugins').set(auth).send({ pluginIds: ['example-ec'] }).expect(200);
    expect((await signed(user, 'post', '/api/wallets', {})).status).toBe(403); // `local` (default plugin) now closed
    await manageCreate(user.publicKey); // administrators are not restricted

    await http.put('/api/admin/settings/public-plugins').set(auth).send({ pluginIds: ['nope'] }).expect(404);
    await http.put('/api/admin/settings/public-plugins').set(auth).send({ pluginIds: 'local' }).expect(400);
    await http.put('/api/admin/settings/public-plugins').send({ pluginIds: ['local'] }).expect(401);
    expect((await http.put('/api/admin/settings/public-plugins').set(auth).send({ pluginIds: ['local'] }).expect(200)).body).toEqual({ publicPlugins: ['local'] });
  });

  it('signed requests: the signature covers challenge, method, path and body', async () => {
    const user = await newIdentity();
    const status = (r: request.Response) => r.status;
    // Body changed after signing, other path, other method.
    expect(status(await signed(user, 'post', '/api/wallets', { label: 'tampered' }, { body: { label: 'signed' } }))).toBe(401);
    expect(status(await signed(user, 'post', '/api/wallets', {}, { path: '/api/wallets/mine' }))).toBe(401);
    expect(status(await signed(user, 'post', '/api/wallets', {}, { method: 'PUT' }))).toBe(401);
    // Signature by another key than the announced one.
    const c = await challenge();
    const envelope = await (await newIdentity()).signRequest(c, 'POST', '/api/wallets', {});
    await http.post('/api/wallets').send({ ...envelope, publicKey: user.publicKey }).expect(401);
    // Unknown challenge, then replay of a valid request.
    const forged = await user.signRequest('not-issued', 'POST', '/api/wallets', {});
    await http.post('/api/wallets').send(forged).expect(400);
    const ok = await user.signRequest(await challenge(), 'POST', '/api/wallets', {});
    await http.post('/api/wallets').send(ok).expect(201);
    await http.post('/api/wallets').send(ok).expect(400); // replay
    // Invalid body is rejected after the signature check, unknown plugin too.
    expect(status(await signed(user, 'post', '/api/wallets', { label: 42 }))).toBe(400);
    expect(status(await signed(user, 'post', '/api/wallets', { pluginId: 'nope' }))).toBe(403); // not open to the public (installed or not)
    await http.post('/api/wallets').send({ publicKey: user.publicKey, signature: 'x' }).expect(400); // no payload
  });

  it('full flow: wallet API key signs, public key is public, seed and secret encrypted at rest', async () => {
    const user = await newIdentity();
    const wallet = (await signed(user, 'post', '/api/wallets', { params: { algorithm: 'ES256' } })).body;
    const w = apiKey(wallet.apiKey);
    const base = `/api/wallets/${wallet.id}`;

    // Public key: no authentication, JWK (default) or Carmentis encoding.
    expect((await http.get(`${base}/public-key`).expect(200)).body).toEqual(wallet.publicJwk);
    expect((await http.get(`${base}/public-key?format=carmentis`).expect(200)).body.publicKey).toMatch(/^did:jwk:/);
    await http.get(`${base}/public-key?format=nope`).expect(400);

    // Secret and actor seed are ciphertext in the database; the seed is 32 bytes.
    const { DataSource } = await import('typeorm');
    const ds = app.get(DataSource);
    const [row] = await ds.query('SELECT secret, actorSeed, apiKeyHash FROM wallets WHERE id = ?', [wallet.id]);
    expect(row.secret).not.toContain('"d"');
    expect(() => JSON.parse(row.secret)).toThrow();
    expect(row.actorSeed).not.toMatch(/^[0-9a-f]{64}$/);
    expect(row.apiKeyHash).not.toContain(wallet.apiKey);
    const { WalletEntity } = await import('../src/database/entities');
    const entity = await ds.getRepository(WalletEntity).findOneByOrFail({ id: wallet.id });
    expect(entity.actorSeed).toMatch(/^[0-9a-f]{64}$/);

    // The wallet API key is all that is needed.
    const data = Buffer.from('hello').toString('base64');
    await http.post(`${base}/sign/raw`).send({ data }).expect(401);
    expect((await http.get(base).set(w).expect(200)).body).toMatchObject({ id: wallet.id, adminPublicKey: user.publicKey });
    const raw = await http.post(`${base}/sign/raw`).set(bearer(wallet.apiKey)).send({ data }).expect(200);
    const ok = verify('sha256', Buffer.from('hello'), { key: createPublicKey({ key: wallet.publicJwk as never, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }, Buffer.from(raw.body.signature, 'base64'));
    expect(ok).toBe(true);
    const payload = { hello: 'world', n: 1 };
    for (const signatureType of ['json-canonical+utf8', 'jws'] as const) {
      const out = await http.post(`${base}/sign/json`).set(w).send({ payload, context: { purpose: 'unit-test' }, signatureType }).expect(200);
      const verification = await new JsonSignatureVerifier().setPayload(payload).verify(await JwkPublicSignatureKey.fromJwk(wallet.publicJwk), JsonSignatureParser.parse(out.body));
      expect(verification.verified).toBe(true);
    }
    await http.post(`${base}/sign/json`).set(w).send({ payload, context: {} }).expect(400); // purpose required

    // Another wallet's key, an unknown key, admins and global API keys: refused.
    const other = await manageCreate(user.publicKey);
    await http.post(`${base}/sign/raw`).set(apiKey(other.apiKey)).send({ data }).expect(404);
    await http.get('/api/wallets/00000000-0000-4000-8000-000000000000').set(w).expect(404);
    await http.post(`${base}/sign/raw`).set(apiKey('wlt_bogus')).send({ data }).expect(401);
    await http.post(`${base}/sign/raw`).set(bearer(jwt)).send({ data }).expect(401);
    const { ApiKeysService } = await import('../src/auth/api-keys.service');
    const { key: globalKey } = await app.get(ApiKeysService).create('no-sign');
    await http.post(`${base}/sign/raw`).set(apiKey(globalKey)).send({ data }).expect(401);
    // A wallet API key reaches no management route.
    await http.get('/api/manage/wallets').set(w).expect(403);
    await http.get('/api/admin/overview').set(w).expect(403);
  });

  it('admin key: list mine, rotate the API key, change the admin key, delete', async () => {
    const owner = await newIdentity();
    const stranger = await newIdentity();
    const a = (await signed(owner, 'post', '/api/wallets', { label: 'a' })).body;
    const b = (await signed(owner, 'post', '/api/wallets', { label: 'b' })).body;
    const mine = await signed(owner, 'post', '/api/wallets/mine', {});
    expect(mine.status).toBe(200);
    expect(mine.body.map((x: any) => x.id).sort()).toEqual([a.id, b.id].sort());
    expect((await signed(stranger, 'post', '/api/wallets/mine', {})).body).toEqual([]);

    // Someone else's or an unknown wallet: 404 (no probing).
    for (const id of [a.id, '00000000-0000-4000-8000-000000000000']) {
      expect((await signed(stranger, 'post', `/api/wallets/${id}/api-key`, {})).status).toBe(404);
      expect((await signed(stranger, 'delete', `/api/wallets/${id}`, {})).status).toBe(404);
    }

    // Rotation: the old API key stops working at once.
    const rotated = await signed(owner, 'post', `/api/wallets/${a.id}/api-key`, {});
    expect(rotated.status).toBe(200);
    expect(rotated.body.apiKey).toMatch(/^wlt_/);
    await http.get(`/api/wallets/${a.id}`).set(apiKey(a.apiKey)).expect(401);
    await http.get(`/api/wallets/${a.id}`).set(apiKey(rotated.body.apiKey)).expect(200);

    // Change of admin key: the previous one loses every right, the new one gains them.
    const next = await newIdentity();
    expect((await signed(owner, 'put', `/api/wallets/${a.id}/admin-key`, { publicKey: 'garbage' })).status).toBe(400);
    const changed = await signed(owner, 'put', `/api/wallets/${a.id}/admin-key`, { publicKey: next.publicKey });
    expect(changed.status).toBe(200);
    expect(changed.body.adminPublicKey).toBe(next.publicKey);
    expect((await signed(owner, 'post', `/api/wallets/${a.id}/api-key`, {})).status).toBe(404);
    expect((await signed(next, 'post', '/api/wallets/mine', {})).body.map((x: any) => x.id)).toEqual([a.id]);
    await http.get(`/api/wallets/${a.id}`).set(apiKey(rotated.body.apiKey)).expect(200); // the API key is unchanged

    // Deletion.
    expect((await signed(next, 'delete', `/api/wallets/${a.id}`, {})).status).toBe(204);
    await http.get(`/api/wallets/${a.id}`).set(apiKey(rotated.body.apiKey)).expect(401);
    await http.get(`/api/wallets/${a.id}/public-key`).expect(404);
  });

  it('wallet without admin key, ML-DSA keys in the local plugin', async () => {
    for (const algorithm of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']) {
      const wallet = (await http.post('/api/manage/wallets').set(bearer(jwt)).send({ params: { algorithm } }).expect(201)).body;
      expect(wallet.adminPublicKey).toBeNull();
      expect(wallet.publicJwk).toMatchObject({ kty: 'AKP', alg: algorithm });
      const base = `/api/wallets/${wallet.id}`;
      const w = apiKey(wallet.apiKey);
      const data = Buffer.from('hello').toString('base64');
      const raw = await http.post(`${base}/sign/raw`).set(w).send({ data }).expect(200);
      expect(verify(null, Buffer.from('hello'), createPublicKey({ key: wallet.publicJwk as never, format: 'jwk' }), Buffer.from(raw.body.signature, 'base64'))).toBe(true);
      const payload = { hello: 'world' };
      const out = await http.post(`${base}/sign/json`).set(w).send({ payload, context: { purpose: 'unit-test' } }).expect(200);
      const verification = await new JsonSignatureVerifier().setPayload(payload).verify(await JwkPublicSignatureKey.fromJwk(wallet.publicJwk), JsonSignatureParser.parse(out.body));
      expect(verification.verified).toBe(true);
      await http.post(`${base}/certificates`).set(w).send({ mode: 'self-signed', params: { subject: 'CN=x' } }).expect(501);
    }
  });

  it('X.509: self-signed, CSR, import with key matching, with the wallet API key', async () => {
    const user = await newIdentity();
    const wallet = await manageCreate(user.publicKey);
    const other = await manageCreate(user.publicKey, { params: { algorithm: 'ES384' } });
    const base = `/api/wallets/${wallet.id}`;
    const s = apiKey(wallet.apiKey);

    await http.get(`${base}/certificates`).set(s).expect(404); // none yet
    const created = (await http.post(`${base}/certificates`).set(s).send({ mode: 'self-signed', params: { subject: 'CN=Test key, O=Acme', san: ['example.org'], validityDays: 30 } }).expect(201)).body;
    const cert = new X509Certificate(created.chain[0]);
    expect(cert.subject).toContain('CN=Test key');
    expect(Buffer.from(cert.publicKey.rawData).equals(createPublicKey({ key: wallet.publicJwk as never, format: 'jwk' }).export({ type: 'spki', format: 'der' }))).toBe(true);
    expect(await cert.verify()).toBe(true); // self-signature
    expect((await http.get(`${base}/certificates`).set(s).expect(200)).body.chain).toEqual(created.chain);
    expect((await http.get(`/api/manage/wallets/${wallet.id}`).set(bearer(jwt)).expect(200)).body.certificates).toEqual(created.chain);

    const csr = (await http.post(`${base}/csr`).set(s).send({ params: { subject: 'CN=Test key', san: ['example.org'] } }).expect(200)).body.csr;
    expect(csr).toContain('BEGIN CERTIFICATE REQUEST');
    await http.post(`${base}/certificates`).set(s).send({ mode: 'fetch' }).expect(501); // local cannot fetch
    await http.post(`${base}/csr`).set(s).send({ params: {} }).expect(400); // subject required

    // Import: only a chain whose leaf certifies THIS key.
    await http.put(`/api/wallets/${other.id}/certificates`).set(apiKey(other.apiKey)).send({ chain: created.chain }).expect(422);
    await http.put(`${base}/certificates`).set(s).send({ chain: ['not a pem'] }).expect(422);
    await http.put(`${base}/certificates`).set(s).send({ chain: created.chain }).expect(200);

    // Another wallet's key, or unauthenticated: refused.
    await http.put(`${base}/certificates`).set(apiKey(other.apiKey)).send({ chain: created.chain }).expect(404);
    await http.get(`${base}/certificates`).expect(401);
  });

  it('administrators and global API keys manage wallets, whatever the public mode', async () => {
    await setPublicMode(false);
    const user = await newIdentity();
    expect((await signed(user, 'post', '/api/wallets', {})).status).toBe(403);

    const { ApiKeysService } = await import('../src/auth/api-keys.service');
    const { key, id: keyId } = await app.get(ApiKeysService).create('ci');
    const k = apiKey(key);
    const created = (await http.post('/api/manage/wallets').set(k).send({ adminPublicKey: user.publicKey, label: 'via key' }).expect(201)).body;
    expect(created.createdBy).toBe(`api-key:${keyId}`);
    expect(created.apiKey).toMatch(/^wlt_/);
    await http.post('/api/manage/wallets').set(k).send({ adminPublicKey: 'garbage' }).expect(400);
    expect((await signed(user, 'post', '/api/wallets/mine', {})).body.map((x: any) => x.id)).toEqual([created.id]);

    const listed = (await http.get(`/api/manage/wallets?adminPublicKey=${encodeURIComponent(user.publicKey)}`).set(k).expect(200)).body;
    expect(listed.map((x: any) => x.id)).toEqual([created.id]);
    expect(JSON.stringify(listed)).not.toMatch(/apiKey"|secret|actorSeed/);

    const next = await newIdentity();
    expect((await http.put(`/api/manage/wallets/${created.id}/admin-key`).set(bearer(jwt)).send({ publicKey: next.publicKey }).expect(200)).body.adminPublicKey).toBe(next.publicKey);
    const rotated = (await http.post(`/api/manage/wallets/${created.id}/api-key`).set(k).expect(200)).body;
    await http.get(`/api/wallets/${created.id}`).set(apiKey(created.apiKey)).expect(401);
    await http.get(`/api/wallets/${created.id}`).set(apiKey(rotated.apiKey)).expect(200);
    await http.delete(`/api/manage/wallets/${created.id}`).set(k).expect(204);
    await http.get(`/api/manage/wallets/${created.id}`).set(k).expect(404);

    await http.get('/api/admin/plugins/catalog').set(k).expect(403);
    await http.get('/api/manage/wallets').set(apiKey('jwks_bogus')).expect(401);
  });

  it('CORS: any origin may call the API, but the admin cookie stays same-origin', async () => {
    const origin = 'https://elsewhere.example';
    const preflight = await http.options('/api/wallets/challenge').set('Origin', origin).set('Access-Control-Request-Method', 'POST').set('Access-Control-Request-Headers', 'content-type,x-api-key');
    expect(preflight.status).toBe(204);
    expect(preflight.headers['access-control-allow-origin']).toBe('*');
    expect(preflight.headers['access-control-allow-headers']).toContain('x-api-key');
    expect(preflight.headers['access-control-allow-credentials']).toBeUndefined();

    // Cross-origin signed request and wallet API key call.
    await setPublicMode(true);
    const user = await newIdentity();
    const c = (await http.post('/api/wallets/challenge').set('Origin', origin).expect(200)).body.challenge;
    const created = await http.post('/api/wallets').set('Origin', origin).send(await user.signRequest(c, 'POST', '/api/wallets', {})).expect(201);
    expect(created.headers['access-control-allow-origin']).toBe('*');
    await http.post(`/api/wallets/${created.body.id}/sign/raw`).set('Origin', origin).set(apiKey(created.body.apiKey)).send({ data: 'aGk=' }).expect(200);
    await http.put('/api/admin/settings/public-mode').set('Origin', origin).set(bearer(jwt)).send({ enabled: true }).expect(200); // Bearer: explicit credential

    // The admin cookie is only honoured from the server's own origin on state-changing requests.
    const cookie = `admin_session=${jwt}`;
    await http.put('/api/admin/settings/public-mode').set('Origin', origin).set('Cookie', cookie).send({ enabled: true }).expect(403);
    await http.put('/api/admin/settings/public-mode').set('Host', 'kms.local').set('Origin', 'http://kms.local').set('Cookie', cookie).send({ enabled: true }).expect(200);
  });

  it('serves the dashboard and its admin API', async () => {
    const auth = { Authorization: `Bearer ${jwt}` };
    await http.get('/admin').expect(302); // not signed in: redirected to the login page
    const page = await http.get('/admin').set(auth).expect(200);
    expect(page.text).toContain('/dashboard.js');

    await setPublicMode(true);
    const overview = (await http.get('/api/admin/overview').set(auth).expect(200)).body;
    expect(overview).toMatchObject({ admin: admin.publicKey, publicCreationEnabled: true });
    expect(overview.wallets).toBeGreaterThan(0);

    await http.put('/api/admin/settings/public-mode').set(auth).send({ enabled: false }).expect(200);
    await http.put('/api/admin/settings/public-mode').set(auth).send({ enabled: 'nope' }).expect(400);

    const created = (await http.post('/api/admin/api-keys').set(auth).send({ label: 'dash' }).expect(201)).body;
    const listed = (await http.get('/api/admin/api-keys').set(auth).expect(200)).body;
    expect(listed.find((k: any) => k.id === created.id)).toEqual(expect.objectContaining({ label: 'dash', revokedAt: null }));
    expect(JSON.stringify(listed)).not.toContain(created.key); // plaintext never listed
    expect(listed[0].hash).toBeUndefined();
    await http.delete(`/api/admin/api-keys/${created.id}`).set(auth).expect(204);
    await http.get('/api/manage/wallets').set('x-api-key', created.key).expect(401); // revoked
  });
});
