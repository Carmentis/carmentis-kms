import { Type } from 'class-transformer';
import { ArrayMaxSize, ArrayMinSize, IsArray, IsBase64, IsDefined, IsIn, IsObject, IsOptional, IsString, MaxLength, ValidateNested } from 'class-validator';

export class AccessKeyDto {
  @IsString() @MaxLength(1024) publicKey!: string;
  @IsOptional() @IsString() @MaxLength(200) label?: string;
}

export class CreateUserspaceDto {
  @IsOptional() @IsString() @MaxLength(200) label?: string;
  @IsOptional() @IsObject() metadata?: Record<string, unknown>;
  @IsOptional() @IsArray() @ValidateNested({ each: true }) @Type(() => AccessKeyDto) accessKeys?: AccessKeyDto[];
}

export class UpdateUserspaceDto {
  @IsOptional() @IsString() @MaxLength(200) label?: string;
  @IsOptional() @IsObject() metadata?: Record<string, unknown>;
}

/** Public creation: authenticated by a session token holding the "userspace/create" scope. */
export class PublicCreateUserspaceDto {
  @IsOptional() @IsString() @MaxLength(200) label?: string;
  @IsOptional() @IsObject() metadata?: Record<string, unknown>;
}

export class CreateSigningKeyDto {
  @IsString() @MaxLength(64) pluginId!: string;
  @IsOptional() @IsString() @MaxLength(200) label?: string;
  @IsOptional() @IsObject() params?: Record<string, unknown>;
}

export class SignRawDto {
  /** Base64 of the bytes to sign. */
  @IsBase64() @MaxLength(1_400_000) data!: string;
}

export class SignJsonDto {
  /** Any JSON value (an object for the "jws" signature type). */
  @IsDefined() payload!: unknown;
  /** Signature context: `purpose` is required, `signedAt` defaults to now. */
  @IsObject() context!: Record<string, unknown>;
  @IsOptional() @IsIn(['json-canonical+utf8', 'jws']) signatureType?: 'json-canonical+utf8' | 'jws';
}

export class CreateCertificateDto {
  /** `fetch`: retrieve it from the key's provider; `self-signed`: generate one. */
  @IsIn(['fetch', 'self-signed']) mode!: 'fetch' | 'self-signed';
  @IsOptional() @IsObject() params?: Record<string, unknown>;
}

export class CsrDto {
  @IsObject() params!: Record<string, unknown>;
}

export class ImportCertificatesDto {
  /** X.509 chain, PEM, leaf first. */
  @IsArray() @ArrayMinSize(1) @ArrayMaxSize(10) @IsString({ each: true }) @MaxLength(20_000, { each: true }) chain!: string[];
}
