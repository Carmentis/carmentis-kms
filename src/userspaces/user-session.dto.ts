import { ArrayMaxSize, ArrayMinSize, IsArray, IsOptional, IsString, IsUUID, MaxLength } from 'class-validator';
import { SignedChallengeDto } from '../auth/signed-challenge.dto';

export class UserChallengeDto {
  /** Omit only for the "userspace/create" scope (public creation). */
  @IsOptional() @IsUUID() userspaceId?: string;
  /** Methods the session will allow (see USER_SCOPES). */
  @IsArray() @ArrayMinSize(1) @ArrayMaxSize(16) @IsString({ each: true }) @MaxLength(64, { each: true }) scopes!: string[];
}

/**
 * Signed challenge opening a session. Same shape as UserChallengeDto plus the signature; the signed
 * payload MUST also contain `userspaceId` (when used) and `scopes`, so the user consents to them.
 */
export class UserLoginDto extends SignedChallengeDto {
  @IsOptional() @IsUUID() userspaceId?: string;
  @IsArray() @ArrayMinSize(1) @ArrayMaxSize(16) @IsString({ each: true }) @MaxLength(64, { each: true }) scopes!: string[];
}
