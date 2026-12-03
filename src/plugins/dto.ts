import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { PLUGIN_METHODS } from './plugin-api';

/** One feature supported by a plugin. */
export class CapabilityDto {
  @ApiProperty({ description: 'Stable method name', example: 'sign/raw' })
  method!: string;

  @ApiPropertyOptional({ description: 'What the method does' })
  description?: string;

  @ApiPropertyOptional({
    type: 'object',
    additionalProperties: true,
    description: 'JSON Schema (draft 2020-12) of the method parameters. Absent when the method takes none.',
    example: { type: 'object', properties: { algorithm: { type: 'string', enum: ['ES256', 'ES384', 'EdDSA'] } } },
  })
  params?: Record<string, unknown>;
}

/** An installed plugin with its static capabilities. Public. */
export class PluginDescriptorDto {
  @ApiProperty({ example: 'local' })
  id!: string;

  @ApiProperty()
  name!: string;

  @ApiPropertyOptional()
  description?: string;

  @ApiPropertyOptional()
  version?: string;

  @ApiProperty({ description: 'True for the plugin built into the server' })
  builtin!: boolean;

  @ApiPropertyOptional({ description: 'URL of the plugin icon' })
  icon?: string;

  @ApiProperty({ description: 'Whether anyone may create a wallet with this plugin (signed POST /api/wallets, when public creation is enabled)' })
  public!: boolean;

  @ApiProperty({ type: [CapabilityDto], description: `Known methods: ${Object.values(PLUGIN_METHODS).join(', ')}` })
  capabilities!: CapabilityDto[];
}

/** Capabilities of one key: those of its plugin that apply to an existing key, plus the server's own. */
export class KeyCapabilitiesDto {
  @ApiProperty({ type: [CapabilityDto] })
  capabilities!: CapabilityDto[];
}
