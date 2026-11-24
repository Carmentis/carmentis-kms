import { BadRequestException, Body, Controller, Get, HttpCode, NotFoundException, Param, ParseUUIDPipe, Post, Put, Query, Req } from '@nestjs/common';
import { ApiCreatedResponse, ApiNotFoundResponse, ApiOkResponse, ApiOperation, ApiQuery, ApiSecurity, ApiTags } from '@nestjs/swagger';
import { Auth, PublicRateLimit, type AuthedRequest } from '../auth/auth.decorators';
import { EX } from '../common/api-examples';
import { KeyCapabilitiesDto } from '../plugins/dto';
import { CreateCertificateDto, CsrDto, ImportCertificatesDto, SignJsonDto, SignRawDto } from './dto';
import { WalletsService } from './wallets.service';

const NOT_THIS_WALLET = 'Unknown wallet, or the API key belongs to another wallet (same answer on purpose)';

/** The wallet in the path must be the one of the API key; otherwise 404, as for an unknown wallet. */
function requireOwnWallet(req: AuthedRequest, id: string): void {
  if (req.principal?.type !== 'wallet' || req.principal.walletId !== id) throw new NotFoundException('Wallet not found');
}

/** Using a wallet: the wallet API key (`wlt_…`, header `x-api-key` or Bearer) is all that is needed. */
@ApiTags('2. Wallet usage (wallet API key)')
@ApiSecurity('wallet-api-key')
@Controller('api/wallets/:id')
@Auth('wallet')
export class WalletController {
  constructor(private readonly wallets: WalletsService) {}

  @Get()
  @ApiOperation({ summary: 'Get the wallet' })
  @ApiOkResponse({ schema: { example: EX.wallet } })
  @ApiNotFoundResponse({ description: NOT_THIS_WALLET })
  get(@Param('id', ParseUUIDPipe) id: string, @Req() req: AuthedRequest) {
    requireOwnWallet(req, id);
    return this.wallets.get(id);
  }

  @Get('capabilities')
  @ApiOperation({ summary: 'Features this wallet supports', description: "Static capabilities of the wallet's plugin, plus those provided by the server. A method that is not listed answers 501." })
  @ApiOkResponse({ type: KeyCapabilitiesDto })
  async capabilities(@Param('id', ParseUUIDPipe) id: string, @Req() req: AuthedRequest) {
    requireOwnWallet(req, id);
    return { capabilities: await this.wallets.capabilities(id) };
  }

  @Post('sign/raw')
  @HttpCode(200)
  @ApiOperation({ summary: 'Sign raw bytes', description: 'ECDSA signatures are `r||s` (IEEE P1363), base64.' })
  @ApiOkResponse({ schema: { example: { signature: 'yqghwlyzSxD9xaotpxb+QPKYwkeMyFJXczW4g+L5JzI9yu2EA1AzlfqtHNWD3+gG5ilCDbnRy2ZEX0/+Nh37KQ==' } } })
  @ApiNotFoundResponse({ description: NOT_THIS_WALLET })
  async signRaw(@Param('id', ParseUUIDPipe) id: string, @Body() dto: SignRawDto, @Req() req: AuthedRequest) {
    requireOwnWallet(req, id);
    const signature = await this.wallets.signRaw(id, new Uint8Array(Buffer.from(dto.data, 'base64')));
    return { signature: Buffer.from(signature).toString('base64') };
  }

  @Post('sign/json')
  @HttpCode(200)
  @ApiOperation({ summary: 'Sign a JSON payload', description: "Returns a Carmentis signature object, verifiable with the SDK `JsonSignatureVerifier` and the wallet's public JWK." })
  @ApiOkResponse({ content: { 'application/json': { examples: { 'json-canonical+utf8': { value: EX.jsonSignature }, jws: { value: { signatureType: 'jws', jws: 'eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCIs….eyJkb2N1bWVudElkIjoiZG9jLTQyIiwi….yqghwlyzSxD9xaotpxb-QPKY…', publicKey: 'did:jwk:eyJjcnYiOiJQLTI1NiIs…' } } } } } })
  @ApiNotFoundResponse({ description: NOT_THIS_WALLET })
  async signJson(@Param('id', ParseUUIDPipe) id: string, @Body() dto: SignJsonDto, @Req() req: AuthedRequest) {
    requireOwnWallet(req, id);
    return this.wallets.signJson(id, { payload: dto.payload, context: dto.context, signatureType: dto.signatureType });
  }

  @Get('certificates')
  @ApiOperation({ summary: 'X.509 chain attached to the wallet key, leaf first', description: '404 when none is attached.' })
  @ApiOkResponse({ schema: { example: { chain: [EX.pemCertificate] } } })
  async certificates(@Param('id', ParseUUIDPipe) id: string, @Req() req: AuthedRequest) {
    requireOwnWallet(req, id);
    return this.wallets.getCertificates(id);
  }

  @Post('certificates')
  @ApiOperation({ summary: 'Obtain an X.509 chain and attach it', description: "`fetch`: from the key provider (remote KMS); `self-signed`: generated with the key. 501 if the wallet's plugin cannot." })
  @ApiCreatedResponse({ schema: { example: { chain: [EX.pemCertificate] } } })
  async createCertificate(@Param('id', ParseUUIDPipe) id: string, @Body() dto: CreateCertificateDto, @Req() req: AuthedRequest) {
    requireOwnWallet(req, id);
    return this.wallets.createCertificate(id, dto.mode, dto.params ?? {});
  }

  @Put('certificates')
  @ApiOperation({ summary: 'Attach an X.509 chain obtained elsewhere (e.g. from a CSR)', description: 'The leaf must certify this key and each certificate must be issued by the next one, otherwise 422.' })
  @ApiOkResponse({ schema: { example: { chain: [EX.pemCertificate] } } })
  async importCertificates(@Param('id', ParseUUIDPipe) id: string, @Body() dto: ImportCertificatesDto, @Req() req: AuthedRequest) {
    requireOwnWallet(req, id);
    return this.wallets.importChain(id, dto.chain);
  }

  @Post('csr')
  @HttpCode(200)
  @ApiOperation({ summary: 'PKCS#10 certificate signing request signed by the wallet key', description: "Nothing is stored. 501 if the wallet's plugin cannot." })
  @ApiOkResponse({ schema: { example: { csr: EX.pemCsr } } })
  async csr(@Param('id', ParseUUIDPipe) id: string, @Body() dto: CsrDto, @Req() req: AuthedRequest) {
    requireOwnWallet(req, id);
    return this.wallets.csr(id, dto.params);
  }
}

/** Public route: no authentication, hence no security requirement in the OpenAPI document. */
@ApiTags('2. Wallet usage (wallet API key)')
@Controller('api/wallets/:id')
@Auth('public')
export class WalletPublicKeyController {
  constructor(private readonly wallets: WalletsService) {}

  /** A public key is not a secret: readable without authentication (rate limited). */
  @Get('public-key')
  @PublicRateLimit()
  @ApiOperation({ summary: 'Public key of a wallet (no authentication)', description: '`format=jwk` (default) returns the JWK itself; `format=carmentis` returns `{ publicKey }`.' })
  @ApiQuery({ name: 'format', enum: ['jwk', 'carmentis'], required: false })
  @ApiOkResponse({ content: { 'application/json': { examples: { jwk: { value: EX.publicJwk }, carmentis: { value: { publicKey: EX.carmentisPublicKey } } } } } })
  publicKey(@Param('id', ParseUUIDPipe) id: string, @Query('format') format = 'jwk') {
    if (format !== 'jwk' && format !== 'carmentis') throw new BadRequestException('format must be "jwk" or "carmentis"');
    return this.wallets.getPublicKey(id, format);
  }
}
