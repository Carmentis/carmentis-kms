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
  UnauthorizedException,
  UploadedFile,
  UseInterceptors,
} from '@nestjs/common';
import { FileInterceptor } from '@nestjs/platform-express';
import type { Response } from 'express';
import { memoryStorage } from 'multer';
import { Auth, type AuthedRequest } from '../auth/auth.decorators';
import { PluginsService } from './plugins.service';

/**
 * Installed plugins with their capabilities (computed on demand by running the plugin, hence not
 * public). Any authenticated caller: administrator, API key or userspace session.
 */
@Controller('api/plugins')
export class PluginsController {
  constructor(private readonly plugins: PluginsService) {}

  @Get()
  @Auth('optional')
  list(@Req() req: AuthedRequest) {
    if (!req.principal) throw new UnauthorizedException('Authentication required');
    return this.plugins.list();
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
