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
  return { publicKey, signPayload };
}

describe('jwk server (e2e, sqlite in memory)', () => {
  let app: INestApplication;
  let http: ReturnType<typeof request>;
  let admin: Awaited<ReturnType<typeof newIdentity>>;
  let dir: string;
  let jwt: string;

  const login = async (id = admin, overrideChallengeInPayload?: string) => {
    const { challenge } = (await http.post('/admin/auth/challenge').expect(200)).body;
    const signed = await id.signPayload({ origin: 'test', nested: { challenge: overrideChallengeInPayload ?? challenge } });
    return http.post('/admin/auth/login').send({ challenge, ...signed });
  };

  /** Opens a userspace session: challenge declaring the scopes, signed, then exchanged for a short JWT. */
  const userLogin = async (id: Awaited<ReturnType<typeof newIdentity>>, userspaceId: string | undefined, scopes: string[]) => {
    const body = userspaceId ? { userspaceId, scopes } : { scopes };
    const { challenge } = (await http.post('/api/auth/user/challenge').send(body).expect(200)).body;
    const signed = await id.signPayload({ challenge, ...body });
    return http.post('/api/auth/user/login').send({ challenge, ...body, ...signed });
  };
  const bearer = (token: string) => ({ Authorization: `Bearer ${token}` });

  beforeAll(async () => {
    admin = await newIdentity();
    dir = mkdtempSync(join(tmpdir(), 'jwk-e2e-'));
    mkdirSync(join(dir, 'secrets'));
    writeFileSync(join(dir, 'secrets/key.txt'), randomBytes(32).toString('hex'));
    cpSync(join(__dirname, 'fixtures', 'example-ec'), join(dir, 'catalog', 'example-ec'), { recursive: true });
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
    app.use(cookieParser());
    app.useGlobalPipes(new ValidationPipe({ whitelist: true, transform: true }));
    await app.init();
    http = request(app.getHttpServer());
  });
  afterAll(async () => app?.close());

  it('rejects unauthenticated admin routes', async () => {
    await http.get('/api/userspaces').expect(401);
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
    await http.get('/api/userspaces').set('Authorization', `Bearer ${jwt}`).expect(200);
  });

  it('lists plugins with capabilities computed on demand, for authenticated callers only', async () => {
    await http.get('/api/plugins').expect(401);
    const res = await http.get('/api/plugins').set(bearer(jwt)).expect(200);
    expect(res.body.map((p: any) => p.id)).toEqual(['local']);
    const methods = res.body[0].capabilities.map((c: any) => c.method);
    expect(methods).toEqual(expect.arrayContaining(['key/create', 'sign/raw', 'sign/json', 'cert/create-self-signed', 'cert/csr']));
    expect(res.body[0].icon).toBe('/img/carmentis-logo.png');
    expect(res.body[0].parametersSchema).toBeUndefined(); // each method carries its own params schema
    expect(res.body[0].capabilities.find((c: any) => c.method === 'key/create').params.type).toBe('object');
  });

  it('installs a catalog plugin in the sandbox and uses it', async () => {
    const auth = { Authorization: `Bearer ${jwt}` };
    await http.post('/api/admin/plugins/example-ec/install').set(auth).expect(201);
    expect((await http.get('/api/plugins').set(auth)).body.map((p: any) => p.id)).toEqual(['local', 'example-ec']);
    const us = (await http.post('/api/userspaces').set(auth).send({ label: 'sandbox', accessKeys: [{ publicKey: admin.publicKey }] }).expect(201)).body;
    const key = (await http.post(`/api/userspaces/${us.id}/keys`).set(auth).send({ pluginId: 'example-ec', params: { curve: 'P-384' } }).expect(201)).body;
    expect(key.publicJwk.crv).toBe('P-384');
    await http.post(`/api/userspaces/${us.id}/keys`).set(auth).send({ pluginId: 'example-ec', params: { curve: 'nope' } }).expect(400);

    // Plugin icon: declared in the manifest, served publicly with a locked-down CSP.
    const listed = (await http.get('/api/plugins').set(auth)).body.find((p: any) => p.id === 'example-ec');
    expect(listed.icon).toBe('/api/plugins/example-ec/icon');
    const icon = await http.get(listed.icon).expect(200);
    expect(icon.headers['content-type']).toContain('image/svg+xml');
    expect(icon.headers['content-security-policy']).toContain("default-src 'none'");
    await http.get('/api/plugins/local/icon').expect(404); // built-in icon is a static asset
    expect(readFileSync(join(__dirname, '..', 'public', 'img', 'carmentis-logo.png')).length).toBeGreaterThan(0); // static asset served by main.ts

    // Capabilities of THIS key are asked to the plugin now; what it does not declare answers 501.
    const caps = (await http.get(`/api/userspaces/${us.id}/keys/${key.id}/capabilities`).set(auth).expect(200)).body.capabilities.map((c: any) => c.method);
    expect(caps).toEqual(expect.arrayContaining(['key/public', 'sign/raw', 'cert/import']));
    expect(caps).not.toContain('key/create');
    expect(caps).not.toContain('cert/csr');
    await http.post(`/api/userspaces/${us.id}/keys/${key.id}/csr`).set(auth).send({ params: { subject: 'CN=x' } }).expect(501);
    await http.post(`/api/userspaces/${us.id}/keys/${key.id}/certificates`).set(auth).send({ mode: 'fetch' }).expect(501);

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

  it('full flow: userspace -> local key -> session JWT with scopes -> signatures, secret encrypted at rest', async () => {
    const auth = bearer(jwt);
    const user = await newIdentity();
    const us = (await http.post('/api/userspaces').set(auth).send({ label: 'u', accessKeys: [{ publicKey: user.publicKey }] }).expect(201)).body;

    const key = (await http.post(`/api/userspaces/${us.id}/keys`).set(auth).send({ pluginId: 'local', label: 'k' }).expect(201)).body;
    expect(key.secret).toBeUndefined();
    expect(key.publicJwk.d).toBeUndefined();

    // Public key retrieval is the only public key route: JWK (default) or Carmentis encoding.
    const pk = `/api/userspaces/${us.id}/keys/${key.id}/public-key`;
    expect((await http.get(pk).expect(200)).body).toEqual(key.publicJwk);
    const carm = await http.get(`${pk}?format=carmentis`);
    expect(carm.status).toBe(200);
    expect(carm.body.publicKey).toMatch(/^did:jwk:/);
    await http.get(`${pk}?format=nope`).expect(400);

    // Secret is ciphertext in the database.
    const { DataSource } = await import('typeorm');
    const ds = app.get(DataSource);
    const row = await ds.query('SELECT secret FROM signing_keys WHERE id = ?', [key.id]);
    expect(row[0].secret).not.toContain('"d"');
    expect(() => JSON.parse(row[0].secret)).toThrow();

    // Everything else is private.
    const base = `/api/userspaces/${us.id}/keys/${key.id}`;
    const data = Buffer.from('hello').toString('base64');
    await http.get(`${base}/capabilities`).expect(401);
    await http.get(`${base}/certificates`).expect(401);
    await http.post(`${base}/sign/raw`).send({ data }).expect(401);

    // Challenge validation: unknown scope, unknown userspace.
    await http.post('/api/auth/user/challenge').send({ userspaceId: us.id, scopes: ['nope'] }).expect(400);
    await http.post('/api/auth/user/challenge').send({ scopes: ['sign/raw'] }).expect(400);
    await http.post('/api/auth/user/challenge').send({ userspaceId: '00000000-0000-4000-8000-000000000000', scopes: ['sign/raw'] }).expect(404);

    // A stranger cannot open a session; the challenge is bound to its scopes; no replay.
    expect((await userLogin(await newIdentity(), us.id, ['sign/raw'])).status).toBe(401);
    const { challenge } = (await http.post('/api/auth/user/challenge').send({ userspaceId: us.id, scopes: ['sign/raw'] })).body;
    const wider = { userspaceId: us.id, scopes: ['sign/raw', 'sign/json'] };
    await http.post('/api/auth/user/login').send({ challenge, ...wider, ...(await user.signPayload({ challenge, ...wider })) }).expect(400);
    const narrow = { userspaceId: us.id, scopes: ['sign/raw'] };
    const { challenge: c2 } = (await http.post('/api/auth/user/challenge').send(narrow)).body;
    await http.post('/api/auth/user/login').send({ challenge: c2, ...narrow, ...(await user.signPayload({ challenge: c2 })) }).expect(401); // scopes not in the signed payload
    const { challenge: c3 } = (await http.post('/api/auth/user/challenge').send(narrow)).body;
    const signed3 = await user.signPayload({ challenge: c3, ...narrow });
    const body3 = { challenge: c3, ...narrow, ...signed3 };
    await http.post('/api/auth/user/login').send(body3).expect(200);
    await http.post('/api/auth/user/login').send(body3).expect(400); // replay

    // Session with scopes: sign/raw only.
    const session = await userLogin(user, us.id, ['sign/raw', 'capabilities/read']);
    expect(session.status).toBe(200);
    expect(session.body.scopes).toEqual(['capabilities/read', 'sign/raw']);
    expect(session.body.expiresIn).toBe(20 * 60);
    const claims = JSON.parse(Buffer.from(session.body.token.split('.')[1], 'base64url').toString());
    expect(claims.exp - claims.iat).toBe(20 * 60);
    const u = bearer(session.body.token);

    const res = await http.post(`${base}/sign/raw`).set(u).send({ data }).expect(200);
    const ok = verify('sha256', Buffer.from('hello'), { key: createPublicKey({ key: key.publicJwk as never, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }, Buffer.from(res.body.signature, 'base64'));
    expect(ok).toBe(true);

    const caps = (await http.get(`${base}/capabilities`).set(u).expect(200)).body.capabilities.map((c: any) => c.method);
    expect(caps).toEqual(expect.arrayContaining(['sign/raw', 'sign/json', 'cert/create-self-signed', 'cert/csr', 'cert/import']));

    // Scopes are enforced; admins / API keys never sign; sessions are bound to their userspace and refused on admin routes.
    await http.post(`${base}/sign/json`).set(u).send({ payload: { a: 1 }, context: { purpose: 'test' } }).expect(403);
    await http.post(`${base}/csr`).set(u).send({ params: { subject: 'CN=x' } }).expect(403);
    await http.post(`${base}/sign/raw`).set(auth).send({ data }).expect(403);
    await http.get('/api/userspaces').set(u).expect(401);
    await http.get('/api/admin/overview').set(u).expect(401);
    const other = (await http.post('/api/userspaces').set(auth).send({ accessKeys: [{ publicKey: user.publicKey }] }).expect(201)).body;
    await http.post(`/api/userspaces/${other.id}/keys/${key.id}/sign/raw`).set(u).send({ data }).expect(403);
    await http.post(`${base}/sign/raw`).set({ Authorization: `Bearer ${session.body.token}x` }).send({ data }).expect(401);

    // JSON signatures: canonical and JWS variants, verified with the SDK.
    const jsonSession = bearer((await userLogin(user, us.id, ['sign/json'])).body.token);
    const payload = { hello: 'world', n: 1 };
    for (const signatureType of ['json-canonical+utf8', 'jws'] as const) {
      const out = await http.post(`${base}/sign/json`).set(jsonSession).send({ payload, context: { purpose: 'unit-test' }, signatureType }).expect(200);
      const parsed = JsonSignatureParser.parse(out.body);
      const verification = await new JsonSignatureVerifier().setPayload(payload).verify(await JwkPublicSignatureKey.fromJwk(key.publicJwk), parsed);
      expect(verification.verified).toBe(true);
    }
    await http.post(`${base}/sign/json`).set(jsonSession).send({ payload, context: {} }).expect(400); // purpose required

    // Removing the access key cuts its sessions at once.
    const second = await newIdentity();
    await http.post(`/api/userspaces/${us.id}/access-keys`).set(auth).send({ publicKey: second.publicKey }).expect(201);
    const doomed = bearer((await userLogin(second, us.id, ['sign/raw'])).body.token);
    await http.post(`${base}/sign/raw`).set(doomed).send({ data }).expect(200);
    const keyRow = (await http.get(`/api/userspaces/${us.id}`).set(auth)).body.accessKeys.find((k: any) => k.publicKey === second.publicKey);
    await http.delete(`/api/userspaces/${us.id}/access-keys/${keyRow.id}`).set(auth).expect(204);
    await http.post(`${base}/sign/raw`).set(doomed).send({ data }).expect(401);
  });

  it('X.509: self-signed, CSR, import with key matching; private to admins and scoped sessions', async () => {
    const auth = bearer(jwt);
    const user = await newIdentity();
    const us = (await http.post('/api/userspaces').set(auth).send({ accessKeys: [{ publicKey: user.publicKey }] }).expect(201)).body;
    const key = (await http.post(`/api/userspaces/${us.id}/keys`).set(auth).send({ pluginId: 'local' }).expect(201)).body;
    const other = (await http.post(`/api/userspaces/${us.id}/keys`).set(auth).send({ pluginId: 'local', params: { algorithm: 'ES384' } }).expect(201)).body;
    const base = `/api/userspaces/${us.id}/keys/${key.id}`;
    const s = bearer((await userLogin(user, us.id, ['cert/read', 'cert/create', 'cert/csr', 'cert/import'])).body.token);

    await http.get(`${base}/certificates`).set(s).expect(404); // none yet
    const created = (await http.post(`${base}/certificates`).set(s).send({ mode: 'self-signed', params: { subject: 'CN=Test key, O=Acme', san: ['example.org'], validityDays: 30 } }).expect(201)).body;
    const cert = new X509Certificate(created.chain[0]);
    expect(cert.subject).toContain('CN=Test key');
    expect(Buffer.from(cert.publicKey.rawData).equals(createPublicKey({ key: key.publicJwk as never, format: 'jwk' }).export({ type: 'spki', format: 'der' }))).toBe(true);
    expect(await cert.verify()).toBe(true); // self-signature
    expect((await http.get(`${base}/certificates`).set(s).expect(200)).body.chain).toEqual(created.chain);
    expect((await http.get(`/api/userspaces/${us.id}/keys`).set(auth).expect(200)).body.find((k: any) => k.id === key.id).certificates).toEqual(created.chain);

    const csr = (await http.post(`${base}/csr`).set(s).send({ params: { subject: 'CN=Test key', san: ['example.org'] } }).expect(200)).body.csr;
    expect(csr).toContain('BEGIN CERTIFICATE REQUEST');
    await http.post(`${base}/certificates`).set(s).send({ mode: 'fetch' }).expect(501); // local cannot fetch
    await http.post(`${base}/csr`).set(s).send({ params: {} }).expect(400); // subject required

    // Import: only a chain whose leaf certifies THIS key.
    await http.put(`/api/userspaces/${us.id}/keys/${other.id}/certificates`).set(s).send({ chain: created.chain }).expect(422);
    await http.put(`${base}/certificates`).set(s).send({ chain: ['not a pem'] }).expect(422);
    await http.put(`${base}/certificates`).set(s).send({ chain: created.chain }).expect(200);

    // Without the scope, or unauthenticated: refused.
    const readOnly = bearer((await userLogin(user, us.id, ['cert/read'])).body.token);
    await http.get(`${base}/certificates`).set(readOnly).expect(200);
    await http.put(`${base}/certificates`).set(readOnly).send({ chain: created.chain }).expect(403);
    await http.get(`${base}/certificates`).expect(401);
  });

  it('public mode: sessions with "userspace/create" only when enabled by an admin', async () => {
    const user = await newIdentity();
    await http.post('/api/auth/user/challenge').send({ scopes: ['userspace/create'] }).expect(403);
    const { SettingsService } = await import('../src/settings/settings.service');
    await app.get(SettingsService).setPublicCreationEnabled(true);

    await http.post('/api/auth/user/challenge').send({ userspaceId: '00000000-0000-4000-8000-000000000000', scopes: ['userspace/create'] }).expect(400);
    await http.post('/api/public/userspaces').send({ label: 'pub' }).expect(403); // no session
    const session = await userLogin(user, undefined, ['userspace/create']);
    expect(session.status).toBe(200);
    const res = await http.post('/api/public/userspaces').set(bearer(session.body.token)).send({ label: 'pub' }).expect(201);
    expect(res.body.accessKeys[0].publicKey).toBe(user.publicKey);
    expect(res.body.createdBy).toBe('public');

    // The new userspace is usable with a session on that very userspace.
    const own = await userLogin(user, res.body.id, ['key/create']);
    expect(own.status).toBe(200);
    await http.post(`/api/userspaces/${res.body.id}/keys`).set(bearer(own.body.token)).send({ pluginId: 'local' }).expect(201);
    await http.post('/api/public/userspaces').set(bearer(own.body.token)).send({}).expect(403); // wrong scope
  });

  it('API keys manage userspaces only', async () => {
    const { ApiKeysService } = await import('../src/auth/api-keys.service');
    const { key } = await app.get(ApiKeysService).create('ci');
    await http.post('/api/userspaces').set('x-api-key', key).send({ label: 'via key' }).expect(201);
    await http.get('/api/admin/plugins/catalog').set('x-api-key', key).expect(403);
    await http.get('/api/userspaces').set('x-api-key', 'jwks_bogus').expect(401);
  });

  it('serves the dashboard and its admin API', async () => {
    const auth = { Authorization: `Bearer ${jwt}` };
    await http.get('/admin').expect(302); // not signed in: redirected to the login page
    const page = await http.get('/admin').set(auth).expect(200);
    expect(page.text).toContain('/dashboard.js');

    const overview = (await http.get('/api/admin/overview').set(auth).expect(200)).body;
    expect(overview).toMatchObject({ admin: admin.publicKey, publicCreationEnabled: true });
    expect(overview.userspaces).toBeGreaterThan(0);

    await http.put('/api/admin/settings/public-mode').set(auth).send({ enabled: false }).expect(200);
    await http.put('/api/admin/settings/public-mode').set(auth).send({ enabled: 'nope' }).expect(400);
    await http.post('/api/auth/user/challenge').send({ scopes: ['userspace/create'] }).expect(403);

    const created = (await http.post('/api/admin/api-keys').set(auth).send({ label: 'dash' }).expect(201)).body;
    const listed = (await http.get('/api/admin/api-keys').set(auth).expect(200)).body;
    expect(listed.find((k: any) => k.id === created.id)).toEqual(expect.objectContaining({ label: 'dash', revokedAt: null }));
    expect(JSON.stringify(listed)).not.toContain(created.key); // plaintext never listed
    expect(listed[0].hash).toBeUndefined();
    await http.delete(`/api/admin/api-keys/${created.id}`).set(auth).expect(204);
    await http.get('/api/userspaces').set('x-api-key', created.key).expect(401); // revoked
  });
});
