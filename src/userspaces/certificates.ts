import { createPublicKey } from 'node:crypto';
import { UnprocessableEntityException } from '@nestjs/common';
import { X509Certificate } from '@peculiar/x509';

const MAX_CHAIN = 10;

/**
 * Parses a PEM chain (leaf first) and checks it is coherent and belongs to the key: the leaf's public
 * key must be the signing key's public key, and each certificate must be issued by the next one.
 * Returns the normalized PEMs.
 */
export function validateChain(chain: unknown, publicJwk: Record<string, unknown>): string[] {
  if (!Array.isArray(chain) || chain.length === 0 || chain.length > MAX_CHAIN || chain.some((c) => typeof c !== 'string')) {
    throw new UnprocessableEntityException(`"chain" must be 1 to ${MAX_CHAIN} PEM certificates, leaf first`);
  }
  let certs: X509Certificate[];
  try {
    certs = (chain as string[]).map((pem) => new X509Certificate(pem));
  } catch {
    throw new UnprocessableEntityException('Invalid X.509 certificate (expected PEM)');
  }

  let expected: Buffer;
  try {
    expected = createPublicKey({ key: publicJwk as never, format: 'jwk' }).export({ type: 'spki', format: 'der' });
  } catch {
    throw new UnprocessableEntityException('The key has no public key usable for certificate checks');
  }
  if (!expected.equals(Buffer.from(certs[0].publicKey.rawData))) {
    throw new UnprocessableEntityException('The public key of the leaf certificate does not match this signing key');
  }
  for (let i = 0; i + 1 < certs.length; i++) {
    if (certs[i].issuer !== certs[i + 1].subject) throw new UnprocessableEntityException(`Certificate ${i} is not issued by certificate ${i + 1}`);
  }
  return certs.map((c) => c.toString('pem'));
}
