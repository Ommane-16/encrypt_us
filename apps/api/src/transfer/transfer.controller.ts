import { Controller, Post, Put, Get, Delete, Param, Body, Req, Headers, UseGuards, HttpCode, ParseIntPipe, BadRequestException } from '@nestjs/common'
import { AuthGuard } from '@nestjs/passport'
import { Throttle } from '@nestjs/throttler'
import { TransferService, TransferError } from './transfer.service.js'

let activeParts = 0
const MAX_ACTIVE_PARTS = Number(process.env.TRANSFER_MAX_CONCURRENT_PARTS) || 64 // per-process back-pressure, not a correctness mechanism

/**
 * Resumable upload protocol (ciphertext only). Every route is scoped to the authenticated user; other users' sessions look
 * like "not found". Bodies are streamed, never buffered (no Multer, no file.buffer).
 */
@Controller('transfer/uploads')
@UseGuards(AuthGuard('jwt'))
export class TransferController {
  constructor(private svc: TransferService) {}

  @Post()
  @Throttle({ default: { limit: 60, ttl: 60000 } })
  create(@Req() req: any, @Body() body: any) {
    if (!body || typeof body !== 'object') throw new BadRequestException('JSON body required')
    return this.svc.create(req.user.userId, body.plaintextSize)
  }

  @Get(':id')
  status(@Req() req: any, @Param('id') id: string) { return this.svc.status(req.user.userId, id) }

  @Put(':id/parts/:k')
  @Throttle({ default: { limit: 3000, ttl: 60000 } })
  async putPart(@Req() req: any, @Param('id') id: string, @Param('k', ParseIntPipe) k: number, @Headers('x-part-sha256') sha?: string) {
    if (activeParts >= MAX_ACTIVE_PARTS) throw new TransferError(503, 'BUSY')
    activeParts++
    try { return await this.svc.putPart(req.user.userId, id, k, req, typeof sha === 'string' ? sha : '') } finally { activeParts-- }
  }

  @Post(':id/complete')
  @HttpCode(200)
  @Throttle({ default: { limit: 60, ttl: 60000 } })
  complete(@Req() req: any, @Param('id') id: string, @Body() body: any) { return this.svc.complete(req.user.userId, id, body?.partsRoot) }

  @Delete(':id')
  @HttpCode(204)
  async abort(@Req() req: any, @Param('id') id: string) { await this.svc.abort(req.user.userId, id) }
}
