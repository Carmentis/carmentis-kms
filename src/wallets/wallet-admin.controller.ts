import { Body, Controller, Delete, ForbiddenException, HttpCode, Param, ParseUUIDPipe, Post, Put, Req, UseGuards } from '@nestjs/common';
import { ApiBody, ApiCreatedResponse, ApiNoContentResponse, ApiNotFoundResponse, ApiOkResponse, ApiOperation, ApiTags } from '@nestjs/swagger';
import type { ClassConstructor } from 'class-transformer';
import type { Request } from 'express';
import { Auth, PublicRateLimit } from '../auth/auth.decorators';
import { ChallengeService } from '../auth/challenge.service';
import { SignatureVerifierService } from '../auth/signature-verifier.service';
import { SignedRequestDto, validateDto } from '../auth/signed-request.dto';
import { EX } from '../common/api-examples';
import { CreateWalletDto, EmptyDto, SetAdminKeyDto } from './dto';
import { SettingsService } from '../settings/settings.service';
import { PublicModeGuard } from './public-mode.guard';
import { WalletsService } from './wallets.service';

const NOT_YOURS = 'Unknown wallet, or the signer is not its admin key (same answer on purpose)';
const SIGNED =
  'Signed request: body = `{ publicKey, signature, payload }` where `payload = { challenge, method, path, body }` ' +
  '(`challenge` from `POST /api/wallets/challenge`, `method` and `path` of this request) and `signature` is the base64 ' +
  'signature of the RFC 8785 canonical JSON of `payload` by the admin key. Only `payload.body` is used.';

const signedBody = (path: string, method: string, body: object) => ({
  type: SignedRequestDto,
  examples: {
    signed: { value: { publicKey: EX.adminPublicKey, signature: 'MEUCIQDk…base64…', payload: { challenge: EX.challenge, method, path, body } } },
  },
});

/**
 * Wallet administration by the admin key, through requests signed over a single-use challenge. The signature
 * covers the method, the path and the body, so a captured request cannot be replayed nor altered.
 */
@ApiTags('1. Wallet administration (signed requests)')
@Controller('api/wallets')
@Auth('public')
export class WalletAdminController {
  constructor(
    private readonly wallets: WalletsService,
    private readonly challenges: ChallengeService,
    private readonly verifier: SignatureVerifierService,
    private readonly settings: SettingsService,
  ) {}

  @Post('challenge')
  @HttpCode(200)
  @PublicRateLimit()
  @ApiOperation({ summary: 'Get a challenge to sign', description: 'Single use, valid `[security].challenge_ttl_seconds`. Embed it in `payload.challenge` of the next signed request.' })
  @ApiOkResponse({ schema: { example: { challenge: EX.challenge } } })
  challenge() {
    return { challenge: this.challenges.issue('wallet-request') };
  }

  @Post()
  @PublicRateLimit()
  @UseGuards(PublicModeGuard)
  @ApiOperation({
    summary: 'Create a wallet (signed by its future admin key)',
    description: `${SIGNED} \`payload.body\`: \`{ pluginId?, params?, label? }\` (\`pluginId\` defaults to \`local\` and must be open to the public: \`public: true\` in GET /api/plugins). The plugin generates the private key, the server generates the actor seed and the wallet API key; the signer becomes the admin key. The API key is returned **once**. 403 when public creation is disabled or the plugin is not open to the public.`,
  })
  @ApiBody(signedBody('/api/wallets', 'POST', { pluginId: 'local', params: { algorithm: 'ES256' }, label: 'Invoices' }))
  @ApiCreatedResponse({ schema: { example: { ...EX.wallet, apiKey: EX.walletApiKey } } })
  async create(@Body() dto: SignedRequestDto, @Req() req: Request) {
    const { publicKey, body } = await this.signed(dto, req, CreateWalletDto);
    const pluginId = body.pluginId ?? 'local';
    if (!(await this.settings.getPublicPlugins()).includes(pluginId)) {
      throw new ForbiddenException(`Plugin ${pluginId} is not open to public wallet creation (see GET /api/plugins, field "public")`);
    }
    return this.wallets.create({ ...body, adminPublicKey: publicKey, createdBy: 'public' });
  }

  @Post('mine')
  @HttpCode(200)
  @ApiOperation({ summary: 'List the wallets administered by the signer', description: `${SIGNED} \`payload.body\`: \`{}\`.` })
  @ApiBody(signedBody('/api/wallets/mine', 'POST', {}))
  @ApiOkResponse({ schema: { example: [EX.wallet] } })
  async mine(@Body() dto: SignedRequestDto, @Req() req: Request) {
    const { publicKey } = await this.signed(dto, req, EmptyDto);
    return this.wallets.listByAdmin(publicKey);
  }

  @Put(':id/admin-key')
  @ApiOperation({ summary: 'Change the admin key of a wallet', description: `${SIGNED} \`payload.body\`: \`{ publicKey }\`, the new admin key. The current admin key loses all rights at once.` })
  @ApiBody(signedBody(`/api/wallets/${EX.walletId}/admin-key`, 'PUT', { publicKey: EX.adminPublicKey }))
  @ApiOkResponse({ schema: { example: EX.wallet } })
  @ApiNotFoundResponse({ description: NOT_YOURS })
  async setAdminKey(@Param('id', ParseUUIDPipe) id: string, @Body() dto: SignedRequestDto, @Req() req: Request) {
    const { body } = await this.signedForWallet(id, dto, req, SetAdminKeyDto);
    return this.wallets.setAdminKey(id, body.publicKey);
  }

  @Post(':id/api-key')
  @HttpCode(200)
  @ApiOperation({ summary: 'Regenerate the wallet API key', description: `${SIGNED} \`payload.body\`: \`{}\`. The previous API key stops working at once; the new one is returned **once**.` })
  @ApiBody(signedBody(`/api/wallets/${EX.walletId}/api-key`, 'POST', {}))
  @ApiOkResponse({ schema: { example: { id: EX.walletId, apiKey: EX.walletApiKey } } })
  @ApiNotFoundResponse({ description: NOT_YOURS })
  async rotateApiKey(@Param('id', ParseUUIDPipe) id: string, @Body() dto: SignedRequestDto, @Req() req: Request) {
    await this.signedForWallet(id, dto, req, EmptyDto);
    return this.wallets.rotateApiKey(id);
  }

  @Delete(':id')
  @HttpCode(204)
  @ApiOperation({ summary: 'Delete a wallet', description: `${SIGNED} \`payload.body\`: \`{}\`. Destroys the private key (or the access configuration), the actor seed and the API key.` })
  @ApiBody(signedBody(`/api/wallets/${EX.walletId}`, 'DELETE', {}))
  @ApiNoContentResponse()
  @ApiNotFoundResponse({ description: NOT_YOURS })
  async remove(@Param('id', ParseUUIDPipe) id: string, @Body() dto: SignedRequestDto, @Req() req: Request) {
    await this.signedForWallet(id, dto, req, EmptyDto);
    await this.wallets.remove(id);
  }

  /** Verifies the signed request and validates its body. */
  private async signed<T extends object>(dto: SignedRequestDto, req: Request, cls: ClassConstructor<T>) {
    const { publicKey, body } = await this.verifier.verifySignedRequest(dto, req);
    return { publicKey, body: await validateDto(cls, body) };
  }

  /** Same, and the signer must be the wallet's admin key (404 otherwise). */
  private async signedForWallet<T extends object>(id: string, dto: SignedRequestDto, req: Request, cls: ClassConstructor<T>) {
    const signed = await this.signed(dto, req, cls);
    await this.wallets.requireAdministeredBy(id, signed.publicKey);
    return signed;
  }
}
