import { BadRequestException, Injectable, Logger, UnauthorizedException } from '@nestjs/common';
import { CryptoEncoderFactory } from '@cmts-dev/carmentis-sdk-core';
import { canonicalize } from 'json-canonicalize';
import { ChallengeService, type ChallengePurpose } from './challenge.service';
import type { SignedChallengeDto } from './signed-challenge.dto';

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

/** Challenge/signature verification shared by admin login and userspace flows. */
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
   * Consumes the challenge, then verifies that `signature` is a valid signature by `publicKey`
   * over the canonical JSON of `payload`, and that `payload.challenge` is the issued challenge
   * (otherwise a captured signature could be replayed against a fresh challenge).
   * Returns the canonical public key and the verified payload.
   */
  async verify(
    dto: SignedChallengeDto,
    purpose: ChallengePurpose,
    scope?: string,
  ): Promise<{ publicKey: string; payload: Record<string, unknown> }> {
    this.challenges.consume(dto.challenge, purpose, scope);
    if (!containsChallenge(dto.payload, dto.challenge)) {
      this.logger.warn(`Signed payload does not embed the issued challenge (payload keys: ${Object.keys(dto.payload).join(', ')})`);
      throw new UnauthorizedException('Signed payload does not match the challenge');
    }

    const encoder = CryptoEncoderFactory.defaultStringSignatureEncoder();
    let valid = false;
    let canonicalKey: string;
    try {
      const key = await encoder.decodePublicKey(dto.publicKey);
      canonicalKey = await encoder.encodePublicKey(key);
      const signature = Uint8Array.from(Buffer.from(dto.signature, 'base64'));
      valid = await key.verify(new TextEncoder().encode(canonicalize(dto.payload)), signature);
    } catch {
      throw new UnauthorizedException('Invalid signature');
    }
    if (!valid) throw new UnauthorizedException('Invalid signature');
    return { publicKey: canonicalKey, payload: dto.payload };
  }
}
