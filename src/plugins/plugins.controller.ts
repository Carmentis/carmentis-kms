import {
  BadRequestException,
  Controller,
  Delete,
  Get,
  HttpCode,
  Param,
  Post,
  Req,
  Res,
  UploadedFile,
  UseInterceptors,
} from '@nestjs/common';
import { FileInterceptor } from '@nestjs/platform-express';
import type { Response } from 'express';
import { memoryStorage } from 'multer';
import { ApiBearerAuth, ApiOkResponse, ApiOperation, ApiTags } from '@nestjs/swagger';
import { Auth } from '../auth/auth.decorators';
import { PluginDescriptorDto } from './dto';
import { SettingsService } from '../settings/settings.service';
import { PluginsService } from './plugins.service';

/** Installed plugins with their static capabilities: public (served from memory, no plugin is run). */
@ApiTags('4. Plugins')
@Controller('api/plugins')
export class PluginsController {
  constructor(
    private readonly plugins: PluginsService,
    private readonly settings: SettingsService,
  ) {}

  @Get()
  @Auth('public')
  @ApiOperation({ summary: 'List installed plugins and what they support', description: 'Public. Capabilities are static (declared by each plugin module, read once when it is loaded). `public` tells whether anyone may create a wallet with the plugin (signed POST /api/wallets, when public creation is enabled).' })
  @ApiOkResponse({ type: [PluginDescriptorDto] })
  async list(): Promise<PluginDescriptorDto[]> {
    const open = new Set(await this.settings.getPublicPlugins());
    return (await this.plugins.list()).map((p) => ({ ...p, public: open.has(p.id) })) as PluginDescriptorDto[];
  }

  /** Plugin icon: not sensitive, public so a plain <img> can load it. Served with a locked-down CSP (SVG safety). */
  @Get(':id/icon')
  @Auth('public')
  icon(@Param('id') id: string, @Res() res: Response) {
    return sendIcon(res, this.plugins.icon(id, 'installed'));
  }
}

function sendIcon(res: Response, icon: { file: string; type: string }) {
  res.set({
    'Content-Type': icon.type,
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; sandbox",
    'Cache-Control': 'public, max-age=300',
  });
  res.sendFile(icon.file);
}

/** Plugin administration (administrators only). */
@ApiTags('Administration')
@ApiBearerAuth()
@Controller('api/admin/plugins')
export class PluginsAdminController {
  constructor(private readonly plugins: PluginsService) {}

  @Get('catalog')
  catalog() {
    return this.plugins.catalog();
  }

  @Get('catalog/:id/icon')
  catalogIcon(@Param('id') id: string, @Res() res: Response) {
    return sendIcon(res, this.plugins.icon(id, 'catalog'));
  }

  @Post('upload')
  @UseInterceptors(FileInterceptor('archive', { storage: memoryStorage(), limits: { fileSize: 10 * 1024 * 1024, files: 1 } }))
  upload(@UploadedFile() file?: { buffer: Buffer }) {
    if (!file) throw new BadRequestException('Missing "archive" file');
    return this.plugins.installArchive(file.buffer);
  }

  @Post(':id/install')
  install(@Param('id') id: string) {
    return this.plugins.install(id);
  }

  @Delete(':id')
  @HttpCode(204)
  uninstall(@Param('id') id: string) {
    return this.plugins.uninstall(id);
  }
}
