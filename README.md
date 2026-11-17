# JWK plugin server

NestJS server managing JWK **signing** keys through plugins, organised in **userspaces**.

- Configuration in `config.toml` (secrets only referenced by file, never inline).
- SQLite or PostgreSQL (chosen in `config.toml`); secrets encrypted at rest (ChaCha20-Poly1305).
- Administrators log in with a public-key challenge/signature (Carmentis Desk) against a whitelist, and get a JWT. Userspace users get a short-lived JWT with scopes the same way.
- Plugins are loaded dynamically and run in a sandboxed child process; only the built-in `local` plugin is available by default.

## Start

```bash
pnpm install
cp config.example.toml config.toml   # optional: every setting has a default
# add your admin public key(s) to [admin].public_keys (otherwise nobody can log in), then:
pnpm build && CONFIG_PATH=./config.toml pnpm start:prod
```

Without a config file the server starts with defaults (127.0.0.1:3000, SQLite in `data/`, secrets in `secrets/`). Missing secret files (database encryption key, JWT secret) are generated with mode 0600 and a warning; **back up the encryption key**. Set `[security].generate_missing_secrets = false` in production to fail instead.

Admin interface: `http://127.0.0.1:3000/admin`. `pnpm test` runs the end-to-end tests (SQLite in memory).

## Authentication

| Caller | Credential | Can |
|---|---|---|
| Administrator | JWT (`admin_session` cookie or `Authorization: Bearer`) obtained via `POST /admin/auth/challenge` + `POST /admin/auth/login` | everything |
| API key (`jwks_…`, generated in the admin UI, `x-api-key` or Bearer) | stored hashed | manage userspaces, keys and certificates (never signs) |
| Userspace user | short-lived session JWT with **scopes**, obtained by signing a challenge with a userspace access key | only the scopes granted at login |

Signed payloads: `signature` is over the RFC 8785 canonical JSON of `payload`, which **must embed** the issued challenge. Challenges are in-memory, single-use, short-lived (`[security].challenge_ttl_seconds`) and bound to a purpose.

Only the **public key** route is public; everything else needs one of the credentials above.

## Userspace sessions (scopes)

1. `POST /api/auth/user/challenge` `{ userspaceId, scopes: [...] }` → `{ challenge, expiresIn }`. The challenge is bound to that userspace and those scopes.
2. Sign `{ challenge, userspaceId, scopes }` (the payload must contain them: the user consents to the scopes) with an access key, then `POST /api/auth/user/login` `{ challenge, userspaceId, scopes, publicKey, signature, payload }` → `{ token, expiresIn, scopes }`.
3. Use the JWT as `Authorization: Bearer`. Lifetime: `[security].user_session_ttl` (default `20m`). Removing an access key cuts its sessions immediately.

Scopes: `userspace/create`, `key/create`, `capabilities/read`, `sign/raw`, `sign/json`, `cert/read`, `cert/create`, `cert/csr`, `cert/import`.

| Route | Scope |
|---|---|
| `POST /api/userspaces/:id/keys` | `key/create` |
| `GET …/keys/:keyId/capabilities` | `capabilities/read` |
| `POST …/keys/:keyId/sign/raw` `{data: base64}` | `sign/raw` (users only) |
| `POST …/keys/:keyId/sign/json` `{payload, context, signatureType?}` | `sign/json` (users only) |
| `GET …/keys/:keyId/certificates` | `cert/read` |
| `POST …/keys/:keyId/certificates` `{mode: "fetch"\|"self-signed", params?}` | `cert/create` |
| `POST …/keys/:keyId/csr` `{params}` | `cert/csr` |
| `PUT …/keys/:keyId/certificates` `{chain: [pem...]}` | `cert/import` |
| `POST /api/public/userspaces` `{label?, metadata?}` | `userspace/create` (no userspaceId; public mode must be enabled) |

`sign/json` returns a Carmentis signature object (`json-canonical+utf8` or `jws`); `sign/raw` returns `{signature: base64}`.
`GET …/keys/:keyId/public-key[?format=jwk|carmentis]` is public (rate limited): `jwk` returns the JWK, `carmentis` returns `{ "publicKey": "<Carmentis string encoding>" }`.

## Certificates (X.509)

Optional, per key. A chain is stored as PEM, leaf first, and is validated on every attach: its leaf must certify the signing key and each certificate must be issued by the next one (422 otherwise).
Obtain it from the key's provider (`fetch`), generate a self-signed one (`self-signed`, supported by `local`), or ask for a **CSR** (`…/csr`), get it signed elsewhere and `PUT` the result back.
A feature the key's plugin does not implement answers **501**.

## Capabilities

`GET …/keys/:keyId/capabilities` returns what this key supports **right now**: it is computed by asking the plugin each time, never stored (a remote KMS may change). The server adds the features it provides itself (`cert/import`). `GET /api/plugins` lists installed plugins with their capabilities (authenticated callers only).

## Public userspace creation

Disabled by default (toggle in the admin UI, or `[userspaces].public_creation_enabled` as initial value). Open a session with the `userspace/create` scope (no `userspaceId`), then `POST /api/public/userspaces`; the session key becomes the access key. Rate limited by `@nestjs/throttler` (`[throttle].public_limit`).

## Plugins

Admins install from the catalog, from a `.tgz` upload, or uninstall (admin UI or `/api/admin/plugins`). Catalog entries are never executed.

A plugin is a directory (npm-pack layout accepted):

```jsonc
// package.json
{ "main": "index.mjs", "version": "1.0.0",
  "jwkPlugin": { "id": "my-kms", "name": "My KMS", "description": "..." } }
```
```js
// index.mjs
export default {
  // Features supported. Without `secret`: what the plugin offers (incl. key/create + its JSON Schema).
  // With `secret`: what THIS key supports. `params` is the JSON Schema of each method's parameters.
  capabilities(secret) { return [{ method: 'key/create', params: { type: 'object', properties: {} } }, { method: 'sign/raw' }]; },
  // Run one method. Throw an error with code 'UNSUPPORTED' for a method you do not implement (HTTP 501).
  handle(method, { secret, params, data /* Uint8Array */ }) { /* ... */ },
};
```
Known methods:

| Method | Input | Returns |
|---|---|---|
| `key/create` | `params` | `{ publicJwk, secret }` (generate a key, or create access to an existing one) |
| `key/public` | `secret` | the public JWK |
| `sign/raw` | `secret`, `data` | `Uint8Array` signature |
| `sign/json` | `secret`, `params: {payload, context, signatureType}` | Carmentis signature object (the `local` plugin uses the SDK `JsonCanonicalUtf8Signer` / `JwsSigner`) |
| `cert/get` | `secret` | `{ chain: [pem...] }` (remote providers) |
| `cert/create-self-signed` | `secret`, `params: {subject, san?, validityDays?}` | `{ chain }` |
| `cert/csr` | `secret`, `params: {subject, san?}` | `{ csr }` (PEM PKCS#10) |

`secret` is opaque JSON (private key, or API key / key id for an external service) and is stored encrypted. A minimal external plugin lives in `test/fixtures/example-ec` (used by the sandbox tests).

Sandbox: one throwaway process per call, empty env, `--permission` with read access to the plugin folder only, 128 MB heap, timeout. Network access is **not** restricted by Node's permission model: enforce it at infrastructure level.

## Out of scope (for now)

Decryption, export and other non-signature operations.
