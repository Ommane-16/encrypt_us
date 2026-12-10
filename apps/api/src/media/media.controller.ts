import {
  Controller,
  Post,
  Get,
  Body,
  Param,
  UseGuards,
  Request,
  Delete,
  Headers,
  Query,
  Res,
} from '@nestjs/common'
import { AuthGuard } from '@nestjs/passport'
import { Throttle } from '@nestjs/throttler'
import { MediaService } from './media.service.js'
import { MediaE2eeService } from './media-e2ee.service.js'
import { sendObject } from '../transfer/range.js'

@Controller('media')
export class MediaController {
  constructor(private mediaService: MediaService, private e2ee: MediaE2eeService) {}

  // ── Recipient-side encrypted media (encryptionVersion 1) ─────────────────
  // The ciphertext is uploaded first through the chunked, resumable protocol (POST /transfer/uploads ...). This call links the
  // completed upload to a media record, the per-recipient key envelopes and the signed manifest, in one transaction.
  @UseGuards(AuthGuard('jwt'))
  @Throttle({ default: { limit: 30, ttl: 60000 } })
  @Post('e2ee/finalize')
  async finalizeE2ee(@Request() req: any, @Body() body: any) {
    return this.e2ee.finalize(req.user.userId, body)
  }

  @UseGuards(AuthGuard('jwt'))
  @Throttle({ default: { limit: 30, ttl: 60000 } })
  @Post(':id/envelopes')
  async addEnvelopes(@Request() req: any, @Param('id') id: string, @Body() body: any) {
    return this.e2ee.addEnvelopes(id, req.user.userId, body)
  }

  /** Non-counting metadata (no view is consumed, no ciphertext/key is returned). */
  @UseGuards(AuthGuard('jwt'))
  @Get(':id/meta')
  async getMeta(@Request() req: any, @Param('id') id: string) {
    return this.mediaService.getById(id, req.user.userId)
  }

  @UseGuards(AuthGuard('jwt'))
  @Get(':id/envelope')
  async getMyEnvelopes(@Request() req: any, @Param('id') id: string) {
    return this.e2ee.getMyEnvelopes(id, req.user.userId)
  }

  @UseGuards(AuthGuard('jwt'))
  @Throttle({ default: { limit: 20, ttl: 60000 } })
  @Post(':id/open')
  async openE2ee(@Request() req: any, @Param('id') id: string) {
    return this.e2ee.open(id, req.user.userId, req.ip)
  }

  /** Streamed, Range-capable ciphertext. Authorization (session, revocation, expiry, envelope) is re-checked on every request. */
  @UseGuards(AuthGuard('jwt'))
  @Throttle({ default: { limit: 3000, ttl: 60000 } })
  @Get(':id/ciphertext')
  async getCiphertext(@Request() req: any, @Param('id') id: string, @Query('session') session: string, @Res() res: any) {
    const obj = await this.e2ee.openCiphertext(id, req.user.userId, session)
    await sendObject(req, res, obj)
  }

  @UseGuards(AuthGuard('jwt'))
  @Post(':id/revoke')
  async revoke(
    @Request() req: any,
    @Param('id') id: string,
    @Body('targetUserId') targetUserId?: string,
  ) {
    return this.mediaService.revoke(id, req.user.userId || req.user.id, targetUserId)
  }

  @UseGuards(AuthGuard('jwt'))
  @Get(':id/audit')
  async getAuditLog(@Request() req: any, @Param('id') id: string) {
    return this.mediaService.getAuditLog(id, req.user.userId || req.user.id)
  }

  @UseGuards(AuthGuard('jwt'))
  @Post(':id/link')
  async createAccessLink(
    @Request() req: any,
    @Param('id') id: string,
    @Body() body: { expirationMinutes?: number; maxViews?: number; passphrase?: string; linkEnvelope?: { iv: string; wrapped: string } },
  ) {
    return this.mediaService.createAccessLink(
      id,
      req.user.userId || req.user.id,
      body.expirationMinutes,
      body.maxViews,
      body.passphrase,
      body.linkEnvelope,
    )
  }

  @UseGuards(AuthGuard('jwt'))
  @Delete(':id')
  async deleteMedia(@Request() req: any, @Param('id') id: string) {
    return this.mediaService.deleteMedia(id, req.user.userId)
  }

  @Throttle({ default: { limit: 20, ttl: 60000 } })
  @UseGuards(AuthGuard('jwt'))
  @Post('links/:token/revoke')
  async revokeLink(@Request() req: any, @Param('token') token: string) {
    return this.mediaService.revokeLink(token, req.user.userId)
  }

  @Throttle({ default: { limit: 30, ttl: 60000 } })
  @Get('link/:token')
  async getLinkAccess(
    @Request() req: any,
    @Param('token') token: string,
    @Headers('x-passphrase') passphrase?: string,
  ) {
    return this.mediaService.getAccessByLink(token, passphrase, req.ip || '127.0.0.1')
  }

  /** Range-capable ciphertext for a secure link. Needs the download token issued by GET link/:token. */
  @Throttle({ default: { limit: 3000, ttl: 60000 } })
  @Get('link/:token/ciphertext')
  async getLinkCiphertext(@Request() req: any, @Param('token') token: string, @Query('dl') dl: string, @Res() res: any) {
    const obj = await this.mediaService.openLinkCiphertext(token, dl)
    await sendObject(req, res, obj)
  }
}
