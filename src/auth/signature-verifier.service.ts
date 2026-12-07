import { BadRequestException, Injectable, Logger, UnauthorizedException } from '@nestjs/common';
import { CryptoEncoderFactory } from '@cmts-dev/carmentis-sdk-core';
import type { Request } from 'express';
import { canonicalize } from 'json-canonicalize';
import { ChallengeService, type ChallengePurpose } from './challenge.service';
import type { SignedChallengeDto } from './signed-challenge.dto';
import type { SignedRequestDto } from './signed-request.dto';

/**
 * True if any string inside the signed payload (at any depth) contains the challenge. The challenge
 * is 256 random bits, so its presence proves the signature covers this very challenge, whatever
 * field the wallet puts it in.
 */
function containsChallenge(value: unknown, challenge: string, depth = 0): boolean {
  if (depth > 8) return false;
  if (typeof value === 'string') return value.includes(challenge);
  if (Array.isArray(value)) return value.some((v) => containsChallenge(v, challenge, depth + 1));
  if (value && typeof value === 'object') return Object.values(value).some((v) => containsChallenge(v, challenge, depth + 1));
  return false;
}

/** Path of the request as the client sees it, without the query string. */
export const requestPath = (req: Request) => req.originalUrl.split('?')[0];

/** Challenge/signature verification shared by admin login and wallet signed requests. */
@Injectable()
export class SignatureVerifierService {
  private readonly logger = new Logger(SignatureVerifierService.name);

  constructor(private readonly challenges: ChallengeService) {}

  /** Returns the canonical string encoding of a public key, or throws if it cannot be decoded. */
  async canonicalPublicKey(encoded: string): Promise<string> {
    const encoder = CryptoEncoderFactory.defaultStringSignatureEncoder();
    try {
      return await encoder.encodePublicKey(await encoder.decodePublicKey(encoded));
    } catch {
      throw new BadRequestException('Invalid public key');
    }
  }

  /**
   * Admin login (Carmentis Desk `auth/pk`): consumes the challenge, then verifies that `signature` is a valid
   * signature by `publicKey` over the canonical JSON of `payload`, and that `payload` embeds the issued
   * challenge (otherwise a captured signature could be replayed against a fresh challenge).
   */
  async verify(dto: SignedChallengeDto, purpose: ChallengePurpose): Promise<{ publicKey: string; payload: Record<string, unknown> }> {
    this.challenges.consume(dto.challenge, purpose);
    if (!containsChallenge(dto.payload, dto.challenge)) {
      this.logger.warn(`Signed payload does not embed the issued challenge (payload keys: ${Object.keys(dto.payload).join(', ')})`);
      throw new UnauthorizedException('Signed payload does not match the challenge');
    }
    return { publicKey: await this.verifySignature(dto.publicKey, dto.signature, dto.payload), payload: dto.payload };
  }

  /**
   * Request signed by a wallet admin key. The signature covers the whole request: `payload` holds the
   * challenge, the HTTP method, the path and the body, and must match the request actually received.
   * The challenge is consumed before any other check, so it can never be replayed. Only `payload.body` is
   * then used by the caller. Returns the canonical signer key and the (not yet validated) body.
   */
  async verifySignedRequest(dto: SignedRequestDto, req: Request): Promise<{ publicKey: string; body: unknown }> {
    const p = dto.payload;
    if (typeof p.challenge !== 'string') throw new BadRequestException('"payload.challenge" is required');
    this.challenges.consume(p.challenge, 'wallet-request');
    if (typeof p.method !== 'string' || p.method.toUpperCase() !== req.method.toUpperCase()) {
      throw new UnauthorizedException('Signed method does not match the request');
    }
    if (typeof p.path !== 'string' || p.path !== requestPath(req)) throw new UnauthorizedException('Signed path does not match the request');
    if (!('body' in p)) throw new BadRequestException('"payload.body" is required');
    const publicKey = await this.verifySignature(dto.publicKey, dto.signature, p);
    return { publicKey, body: p.body };
  }

  /** Verifies `signature` (base64) by `publicKey` over the RFC 8785 canonical JSON of `payload`; returns the canonical key. */
  private async verifySignature(publicKey: string, signature: string, payload: unknown): Promise<string> {
    const encoder = CryptoEncoderFactory.defaultStringSignatureEncoder();
    let valid = false;
    let canonicalKey: string;
    try {
      const key = await encoder.decodePublicKey(publicKey);
      canonicalKey = await encoder.encodePublicKey(key);
      valid = await key.verify(new TextEncoder().encode(canonicalize(payload)), Uint8Array.from(Buffer.from(signature, 'base64')));
    } catch (err) {
      this.logger.warn(`Signature verification failed for key ${publicKey.slice(0, 80)}: ${err instanceof Error ? err.message : String(err)}`);
      throw new UnauthorizedException('Invalid signature');
    }
    if (!valid) {
      this.logger.warn(`Invalid signature for key ${canonicalKey}`);
      throw new UnauthorizedException('Invalid signature');
    }
    return canonicalKey;
  }
}
