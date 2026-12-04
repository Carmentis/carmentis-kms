import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { ArrayMaxSize, ArrayMinSize, IsArray, IsBase64, IsDefined, IsIn, IsObject, IsOptional, IsString, MaxLength } from 'class-validator';
import { EX } from '../common/api-examples';

/** `payload.body` of a signed POST /api/wallets: the signer becomes the admin key. */
export class CreateWalletDto {
  @ApiPropertyOptional({ description: 'Installed plugin id generating the private key (see GET /api/plugins)', default: 'local', example: 'local' })
  @IsOptional() @IsString() @MaxLength(64) pluginId?: string;

  @ApiPropertyOptional({ description: "Validated against the plugin's `key/create` JSON Schema", example: { algorithm: 'ES256' } })
  @IsOptional() @IsObject() params?: Record<string, unknown>;

  @ApiPropertyOptional({ example: 'Invoices' })
  @IsOptional() @IsString() @MaxLength(200) label?: string;
}

/** Creation by an administrator or a global API key, on behalf of the holder of `adminPublicKey`. */
export class ManageCreateWalletDto extends CreateWalletDto {
  @ApiPropertyOptional({ description: 'Public key administering the wallet, Carmentis string encoding. Optional: without it the wallet has no admin key (it can be set later).', example: EX.adminPublicKey })
  @IsOptional() @IsString() @MaxLength(16384) adminPublicKey?: string;
}

export class SetAdminKeyDto {
  @ApiProperty({ description: 'New admin public key, Carmentis string encoding', example: EX.adminPublicKey })
  @IsString() @MaxLength(16384) publicKey!: string;
}

/** `payload.body` of signed requests carrying no input. */
export class EmptyDto {}

export class SignRawDto {
  @ApiProperty({ description: 'Base64 of the bytes to sign', example: 'aGVsbG8gd29ybGQ=' })
  @IsBase64() @MaxLength(1_400_000) data!: string;
}

export class SignJsonDto {
  @ApiProperty({ description: 'Any JSON value (an object for the "jws" signature type)', example: EX.payload })
  @IsDefined() payload!: unknown;

  @ApiProperty({ description: 'Signature context: `purpose` is required, `signedAt` (ms) defaults to now', example: { purpose: 'invoice-approval' } })
  @IsObject() context!: Record<string, unknown>;

  @ApiPropertyOptional({ enum: ['json-canonical+utf8', 'jws'], default: 'json-canonical+utf8' })
  @IsOptional() @IsIn(['json-canonical+utf8', 'jws']) signatureType?: 'json-canonical+utf8' | 'jws';
}

export class CreateCertificateDto {
  @ApiProperty({ enum: ['fetch', 'self-signed'], description: '`fetch`: retrieve it from the key provider; `self-signed`: generate one', example: 'self-signed' })
  @IsIn(['fetch', 'self-signed']) mode!: 'fetch' | 'self-signed';

  @ApiPropertyOptional({ description: 'For self-signed: subject, san, validityDays', example: { subject: 'CN=My key, O=Acme', san: ['example.org'], validityDays: 365 } })
  @IsOptional() @IsObject() params?: Record<string, unknown>;
}

export class CsrDto {
  @ApiProperty({ example: { subject: 'CN=My key, O=Acme', san: ['example.org'] } })
  @IsObject() params!: Record<string, unknown>;
}

export class ImportCertificatesDto {
  @ApiProperty({ description: 'X.509 chain, PEM, leaf first', example: [EX.pemCertificate] })
  @IsArray() @ArrayMinSize(1) @ArrayMaxSize(10) @IsString({ each: true }) @MaxLength(20_000, { each: true }) chain!: string[];
}
