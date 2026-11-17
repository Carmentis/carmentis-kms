import { IsObject, IsString, MaxLength } from 'class-validator';

/** What a client sends back after signing a challenge (shape of a Carmentis Desk `auth/pk` response). */
export class SignedChallengeDto {
  @IsString()
  @MaxLength(256)
  challenge!: string;

  @IsString()
  @MaxLength(1024)
  publicKey!: string;

  /** Base64 signature over the RFC 8785 canonical JSON of `payload`. */
  @IsString()
  @MaxLength(8192)
  signature!: string;

  /** Signed object. It MUST embed the issued challenge (any field). */
  @IsObject()
  payload!: Record<string, unknown>;
}
