import { Body, Controller, Delete, Get, HttpCode, Param, ParseUUIDPipe, Post, Put, Query, Req } from '@nestjs/common';
import { ApiBearerAuth, ApiCreatedResponse, ApiNoContentResponse, ApiOkResponse, ApiOperation, ApiQuery, ApiSecurity, ApiTags } from '@nestjs/swagger';
import { Auth, type AuthedRequest } from '../auth/auth.decorators';
import { EX } from '../common/api-examples';
import { ManageCreateWalletDto, SetAdminKeyDto } from './dto';
import { WalletsService } from './wallets.service';

const principalLabel = (req: AuthedRequest) => (req.principal?.type === 'api-key' ? `api-key:${req.principal.id}` : 'admin');

/**
 * Wallet management by server administrators (JWT) and global API keys (`jwks_…`). They manage wallets but
 * never use them: signing needs the wallet API key.
 */
@ApiTags('3. Wallet management (administrators / API keys)')
@ApiBearerAuth()
@ApiSecurity('api-key')
@Controller('api/manage/wallets')
@Auth('manage')
export class ManageWalletsController {
  constructor(private readonly wallets: WalletsService) {}

  @Get()
  @ApiOperation({ summary: 'List wallets', description: 'Optionally only those administered by `adminPublicKey`.' })
  @ApiQuery({ name: 'adminPublicKey', required: false })
  @ApiOkResponse({ schema: { example: [{ ...EX.wallet, createdBy: 'admin' }] } })
  list(@Query('adminPublicKey') adminPublicKey?: string) {
    return this.wallets.list({ adminPublicKey: adminPublicKey || undefined });
  }

  @Post()
  @ApiOperation({
    summary: 'Create a wallet, optionally for the holder of `adminPublicKey`',
    description: 'Works whether public creation is enabled or not. The wallet API key is returned **once**: hand it over to the user.',
  })
  @ApiCreatedResponse({ schema: { example: { ...EX.wallet, createdBy: 'admin', apiKey: EX.walletApiKey } } })
  create(@Body() dto: ManageCreateWalletDto, @Req() req: AuthedRequest) {
    return this.wallets.create({ ...dto, createdBy: principalLabel(req) });
  }

  @Get(':id')
  @ApiOperation({ summary: 'Get a wallet' })
  @ApiOkResponse({ schema: { example: EX.wallet } })
  get(@Param('id', ParseUUIDPipe) id: string) {
    return this.wallets.get(id);
  }

  @Put(':id/admin-key')
  @ApiOperation({ summary: 'Change the admin key of a wallet' })
  @ApiOkResponse({ schema: { example: EX.wallet } })
  setAdminKey(@Param('id', ParseUUIDPipe) id: string, @Body() dto: SetAdminKeyDto) {
    return this.wallets.setAdminKey(id, dto.publicKey);
  }

  @Post(':id/api-key')
  @HttpCode(200)
  @ApiOperation({ summary: 'Regenerate the wallet API key', description: 'The previous key stops working at once; the new one is returned **once**.' })
  @ApiOkResponse({ schema: { example: { id: EX.walletId, apiKey: EX.walletApiKey } } })
  rotateApiKey(@Param('id', ParseUUIDPipe) id: string) {
    return this.wallets.rotateApiKey(id);
  }

  @Delete(':id')
  @HttpCode(204)
  @ApiOperation({ summary: 'Delete a wallet (private key, actor seed and API key)' })
  @ApiNoContentResponse()
  remove(@Param('id', ParseUUIDPipe) id: string) {
    return this.wallets.remove(id);
  }
}
