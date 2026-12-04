import { ApiProperty } from '@nestjs/swagger';
import { IsObject, IsString, MaxLength } from 'class-validator';

/** What a client sends back after signing a challenge (shape of a Carmentis Desk `auth/pk` response). */
export class SignedChallengeDto {
  @ApiProperty({ description: 'Challenge issued by the server (single use, short-lived)', example: 'q3J1Yk0rVnR6WkNhR0ZsM0lUSlQ5bWRPc1hYQmV3cz0=' })
  @IsString()
  @MaxLength(256)
  challenge!: string;

  @ApiProperty({ description: 'Signer public key, Carmentis string encoding', example: 'sig:secp256k1:pk:02886fc73c81437767c1dede0d5682ffc0518e803610af9d61e1ada315cc055b12' })
  @IsString()
  @MaxLength(16384)
  publicKey!: string;

  /** Base64 signature over the RFC 8785 canonical JSON of `payload`. */
  @ApiProperty({ description: 'Base64 signature over the RFC 8785 canonical JSON of `payload`', example: 'MEUCIQDk…base64…' })
  @IsString()
  @MaxLength(8192)
  signature!: string;

  /** Signed object. It MUST embed the issued challenge (any field). */
  @ApiProperty({ description: 'The signed object; it must embed the challenge (any field)', example: { challenge: 'q3J1Yk0rVnR6WkNhR0ZsM0lUSlQ5bWRPc1hYQmV3cz0=' } })
  @IsObject()
  payload!: Record<string, unknown>;
}
