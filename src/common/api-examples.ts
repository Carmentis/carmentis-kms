// Example values shown in the OpenAPI documentation (/api/docs). Illustrative only.

const walletId = '6f1c2a9e-3b7d-4c55-9a8e-2f0d41b7c3aa';
const adminPublicKey = 'sig:secp256k1:pk:02886fc73c81437767c1dede0d5682ffc0518e803610af9d61e1ada315cc055b12';
const publicJwk = {
  kty: 'EC',
  crv: 'P-256',
  x: 'kEmzTXQ-cPrVDYnfTX2ZBFNBX6l5Ug4xfg4HedPHw9s',
  y: 'QBiyfalgRb6bIgwxGLDL3B_THz9b5EGLz1Pil2t_A00',
  alg: 'ES256',
  use: 'sig',
};
const payload = { documentId: 'doc-42', title: 'Purchase order', amount: { value: 1250.5, currency: 'EUR' } };

export const EX = {
  walletId,
  adminPublicKey,
  publicJwk,
  payload,
  challenge: 'q3J1Yk0rVnR6WkNhR0ZsM0lUSlQ5bWRPc1hYQmV3cz0=',
  walletApiKey: 'wlt_Hk3u9bW0pYc1x2ZQm7rT4sVfN8aLd5eG6jKoPq1RzS0',
  wallet: { id: walletId, label: 'Invoices', pluginId: 'local', publicJwk, adminPublicKey, certificates: null, createdBy: 'public', createdAt: '2026-11-19T10:00:00.000Z' },
  carmentisPublicKey:
    'did:jwk:eyJhbGciOiJFUzI1NiIsImNydiI6IlAtMjU2Iiwia3R5IjoiRUMiLCJ1c2UiOiJzaWciLCJ4Ijoia0VtelRYUS1jUHJWRFluZlRYMlpCRk5CWDZsNVVnNHhmZzRIZWRQSHc5cyIsInkiOiJRQml5ZmFsZ1JiNmJJZ3d4R0xETDNCX1RIejliNUVHTHoxUGlsMnRfQTAwIn0',
  jsonSignature: {
    signatureType: 'json-canonical+utf8',
    context: { signedAt: 1795600000000, purpose: 'invoice-approval' },
    signature: 'uwkg2h3gIpDfP5Xi7iU9EzUa2C26tw7p8R/sVWztn5g6+0xh8hdaWRWnmCTq9gYmaJdMfdQzhViBXLgX7xrGRQ==',
    payload,
    publicKey: 'did:jwk:eyJjcnYiOiJQLTI1NiIsImt0eSI6IkVDIiwieCI6…',
  },
  pemCertificate: '-----BEGIN CERTIFICATE-----\nMIIBjTCCATOgAwIBAgIQ…\n-----END CERTIFICATE-----',
  pemCsr: '-----BEGIN CERTIFICATE REQUEST-----\nMIHzMIGaAgEAMBQxEjAQBgNV…\n-----END CERTIFICATE REQUEST-----',
};
