import { BadRequestException } from '@nestjs/common';
import { ApiProperty } from '@nestjs/swagger';
import { plainToInstance, type ClassConstructor } from 'class-transformer';
import { IsObject, IsString, MaxLength, validate } from 'class-validator';

/** What the admin key signs: the whole request (challenge, method, path and body). */
export interface SignedRequestPayload {
  challenge: string;
  method: string;
  path: string;
  body: Record<string, unknown>;
}

/**
 * Body of a request authenticated by a wallet admin key. `signature` is over the RFC 8785 canonical JSON of
 * `payload`. `payload` is deliberately validated as a plain object only: the global ValidationPipe must not
 * strip anything from it before the signature is checked. Its structure is checked afterwards.
 */
export class SignedRequestDto {
  @ApiProperty({ description: 'Signer (admin) public key, Carmentis string encoding', example: 'sig:secp256k1:pk:02886fc73c81437767c1dede0d5682ffc0518e803610af9d61e1ada315cc055b12' })
  @IsString()
  @MaxLength(16384)
  publicKey!: string;

  @ApiProperty({ description: 'Base64 signature over the RFC 8785 canonical JSON of `payload`', example: 'MEUCIQDk…base64…' })
  @IsString()
  @MaxLength(8192)
  signature!: string;

  @ApiProperty({
    description:
      'The signed request: `challenge` (from POST /api/wallets/challenge), `method` and `path` of this very request (path without query string), and `body`, the operation input.',
    example: { challenge: 'q3J1Yk0rVnR6WkNhR0ZsM0lUSlQ5bWRPc1hYQmV3cz0=', method: 'POST', path: '/api/wallets', body: { pluginId: 'local', params: { algorithm: 'ES256' } } },
  })
  @IsObject()
  payload!: Record<string, unknown>;
}

/** Validates a plain object against a class-validator DTO (as the global ValidationPipe would), or throws 400. */
export async function validateDto<T extends object>(cls: ClassConstructor<T>, plain: unknown): Promise<T> {
  if (!plain || typeof plain !== 'object' || Array.isArray(plain)) throw new BadRequestException('"payload.body" must be an object');
  const instance = plainToInstance(cls, plain);
  const errors = await validate(instance, { whitelist: true, forbidUnknownValues: false /* EmptyDto has no metadata */ });
  if (errors.length) {
    const messages = errors.flatMap((e) => Object.values(e.constraints ?? { invalid: `${e.property} is invalid` }));
    throw new BadRequestException(messages.map((m) => `payload.body: ${m}`));
  }
  return instance;
}
