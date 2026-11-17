import { BadRequestException, Body, Controller, Delete, ForbiddenException, Get, HttpCode, Param, ParseUUIDPipe, Patch, Post, Put, Query, Req, UseGuards } from '@nestjs/common';
import { ApiOperation, ApiQuery } from '@nestjs/swagger';
import { Auth, PublicRateLimit, type AuthedRequest } from '../auth/auth.decorators';
import {
  AccessKeyDto,
  CreateCertificateDto,
  CreateSigningKeyDto,
  CreateUserspaceDto,
  CsrDto,
  ImportCertificatesDto,
  PublicCreateUserspaceDto,
  SignJsonDto,
  SignRawDto,
  UpdateUserspaceDto,
} from './dto';
import { PublicModeGuard } from './public-mode.guard';
import { UserspaceAccessService } from './userspace-access.service';
import { UserspacesService } from './userspaces.service';

const principalLabel = (req: AuthedRequest) => (req.principal?.type === 'api-key' ? `api-key:${req.principal.id}` : 'admin');

/**
 * Userspace management: administrator JWT or API key. Routes a userspace user may call are marked
 * `@Auth('optional')`: they accept a session token (see UserSessionController) and authorize it with
 * UserspaceAccessService (same userspace + scope granted at login).
 */
@Controller('api/userspaces')
@Auth('manage')
export class UserspacesController {
  constructor(
    private readonly userspaces: UserspacesService,
    private readonly access: UserspaceAccessService,
  ) {}

  @Post()
  create(@Body() dto: CreateUserspaceDto, @Req() req: AuthedRequest) {
    return this.userspaces.create({ ...dto, createdBy: principalLabel(req) });
  }

  @Get()
  list() {
    return this.userspaces.list();
  }

  @Get(':id')
  get(@Param('id', ParseUUIDPipe) id: string) {
    return this.userspaces.get(id);
  }

  @Patch(':id')
  update(@Param('id', ParseUUIDPipe) id: string, @Body() dto: UpdateUserspaceDto) {
    return this.userspaces.update(id, dto);
  }

  @Delete(':id')
  @HttpCode(204)
  remove(@Param('id', ParseUUIDPipe) id: string) {
    return this.userspaces.remove(id);
  }

  @Post(':id/access-keys')
  addAccessKey(@Param('id', ParseUUIDPipe) id: string, @Body() dto: AccessKeyDto) {
    return this.userspaces.addAccessKey(id, dto);
  }

  @Delete(':id/access-keys/:keyId')
  @HttpCode(204)
  removeAccessKey(@Param('id', ParseUUIDPipe) id: string, @Param('keyId', ParseUUIDPipe) keyId: string) {
    return this.userspaces.removeAccessKey(id, keyId);
  }

  @Get(':id/keys')
  listKeys(@Param('id', ParseUUIDPipe) id: string) {
    return this.userspaces.listSigningKeys(id);
  }

  /** A public key is not a secret: readable without authentication (rate limited). */
  @Get(':id/keys/:keyId/public-key')
  @Auth('public')
  @PublicRateLimit()
  @ApiOperation({ summary: 'Public key of a signing key, as a JWK (default) or Carmentis-encoded string' })
  @ApiQuery({ name: 'format', enum: ['jwk', 'carmentis'], required: false, description: 'jwk → the JWK itself; carmentis → { "publicKey": "<encoded>" }' })
  publicKey(
    @Param('id', ParseUUIDPipe) id: string,
    @Param('keyId', ParseUUIDPipe) keyId: string,
    @Query('format') format = 'jwk',
  ) {
    if (format !== 'jwk' && format !== 'carmentis') throw new BadRequestException('format must be "jwk" or "carmentis"');
    return this.userspaces.getPublicKey(id, keyId, format);
  }

  @Delete(':id/keys/:keyId')
  @HttpCode(204)
  removeKey(@Param('id', ParseUUIDPipe) id: string, @Param('keyId', ParseUUIDPipe) keyId: string) {
    return this.userspaces.removeSigningKey(id, keyId);
  }

  // ----- Routes open to userspace users (session token + scope) or to administrators / API keys -----

  @Post(':id/keys')
  @Auth('optional')
  @ApiOperation({ summary: 'Create a signing key (scope: key/create)' })
  async createKey(@Param('id', ParseUUIDPipe) id: string, @Body() dto: CreateSigningKeyDto, @Req() req: AuthedRequest) {
    await this.access.authorize(req.principal, id, { scope: 'key/create', managers: true });
    return this.userspaces.createSigningKey(id, dto);
  }

  @Get(':id/keys/:keyId/capabilities')
  @Auth('optional')
  @ApiOperation({ summary: 'Features this key supports right now, computed by its plugin (scope: capabilities/read)' })
  async capabilities(@Param('id', ParseUUIDPipe) id: string, @Param('keyId', ParseUUIDPipe) keyId: string, @Req() req: AuthedRequest) {
    await this.access.authorize(req.principal, id, { scope: 'capabilities/read', managers: true });
    return { capabilities: await this.userspaces.capabilities(id, keyId) };
  }

  @Post(':id/keys/:keyId/sign/raw')
  @Auth('optional')
  @HttpCode(200)
  @ApiOperation({ summary: 'Sign raw bytes (scope: sign/raw; userspace users only)' })
  async signRaw(
    @Param('id', ParseUUIDPipe) id: string,
    @Param('keyId', ParseUUIDPipe) keyId: string,
    @Body() dto: SignRawDto,
    @Req() req: AuthedRequest,
  ) {
    await this.access.authorize(req.principal, id, { scope: 'sign/raw', managers: false });
    const signature = await this.userspaces.signRaw(id, keyId, new Uint8Array(Buffer.from(dto.data, 'base64')));
    return { signature: Buffer.from(signature).toString('base64') };
  }

  @Post(':id/keys/:keyId/sign/json')
  @Auth('optional')
  @HttpCode(200)
  @ApiOperation({ summary: 'Sign a JSON payload, returns a Carmentis signature object (scope: sign/json; userspace users only)' })
  async signJson(
    @Param('id', ParseUUIDPipe) id: string,
    @Param('keyId', ParseUUIDPipe) keyId: string,
    @Body() dto: SignJsonDto,
    @Req() req: AuthedRequest,
  ) {
    await this.access.authorize(req.principal, id, { scope: 'sign/json', managers: false });
    return this.userspaces.signJson(id, keyId, { payload: dto.payload, context: dto.context, signatureType: dto.signatureType });
  }

  @Get(':id/keys/:keyId/certificates')
  @Auth('optional')
  @ApiOperation({ summary: 'X.509 chain attached to the key, leaf first (scope: cert/read)' })
  async certificates(@Param('id', ParseUUIDPipe) id: string, @Param('keyId', ParseUUIDPipe) keyId: string, @Req() req: AuthedRequest) {
    await this.access.authorize(req.principal, id, { scope: 'cert/read', managers: true });
    return this.userspaces.getCertificates(id, keyId);
  }

  @Post(':id/keys/:keyId/certificates')
  @Auth('optional')
  @ApiOperation({ summary: 'Obtain an X.509 chain from the key provider ("fetch") or generate a self-signed one, and attach it (scope: cert/create)' })
  async createCertificate(
    @Param('id', ParseUUIDPipe) id: string,
    @Param('keyId', ParseUUIDPipe) keyId: string,
    @Body() dto: CreateCertificateDto,
    @Req() req: AuthedRequest,
  ) {
    await this.access.authorize(req.principal, id, { scope: 'cert/create', managers: true });
    return this.userspaces.createCertificate(id, keyId, dto.mode, dto.params ?? {});
  }

  @Put(':id/keys/:keyId/certificates')
  @Auth('optional')
  @ApiOperation({ summary: 'Attach an X.509 chain obtained elsewhere (e.g. from a CSR); the leaf must certify this key (scope: cert/import)' })
  async importCertificates(
    @Param('id', ParseUUIDPipe) id: string,
    @Param('keyId', ParseUUIDPipe) keyId: string,
    @Body() dto: ImportCertificatesDto,
    @Req() req: AuthedRequest,
  ) {
    await this.access.authorize(req.principal, id, { scope: 'cert/import', managers: true });
    return this.userspaces.importChain(id, keyId, dto.chain);
  }

  @Post(':id/keys/:keyId/csr')
  @Auth('optional')
  @HttpCode(200)
  @ApiOperation({ summary: 'PKCS#10 certificate signing request signed by the key; nothing is stored (scope: cert/csr)' })
  async csr(
    @Param('id', ParseUUIDPipe) id: string,
    @Param('keyId', ParseUUIDPipe) keyId: string,
    @Body() dto: CsrDto,
    @Req() req: AuthedRequest,
  ) {
    await this.access.authorize(req.principal, id, { scope: 'cert/csr', managers: true });
    return this.userspaces.csr(id, keyId, dto.params);
  }
}

/** Public mode: a user creates a userspace with a session token holding the "userspace/create" scope. */
@Controller('api/public/userspaces')
@Auth('optional')
@PublicRateLimit()
@UseGuards(PublicModeGuard)
export class PublicUserspacesController {
  constructor(private readonly userspaces: UserspacesService) {}

  @Post()
  @ApiOperation({ summary: 'Create a userspace; the session key becomes its access key (scope: userspace/create)' })
  create(@Body() dto: PublicCreateUserspaceDto, @Req() req: AuthedRequest) {
    const p = req.principal;
    if (p?.type !== 'user' || p.userspaceId || !p.scopes.includes('userspace/create')) {
      throw new ForbiddenException('A session token with the "userspace/create" scope is required');
    }
    return this.userspaces.create({ label: dto.label, metadata: dto.metadata, createdBy: 'public', accessKeys: [{ publicKey: p.publicKey }] });
  }
}
