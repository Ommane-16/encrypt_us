import { Controller, Get, Post, Body, Param, UseGuards, Request } from '@nestjs/common'
import { AuthGuard } from '@nestjs/passport'
import { Throttle } from '@nestjs/throttler'
import { KeysService } from './keys.service.js'

@Controller('keys')
@UseGuards(AuthGuard('jwt'))
export class KeysController {
  constructor(private keys: KeysService) {}

  @Get('me')
  listMine(@Request() req: any) {
    return this.keys.listMine(req.user.userId)
  }

  @Throttle({ default: { limit: 10, ttl: 60000 } })
  @Post()
  register(@Request() req: any, @Body() body: any) {
    return this.keys.register(req.user.userId, body, req.ip)
  }

  @Throttle({ default: { limit: 5, ttl: 60000 } })
  @Post('rotate')
  rotate(@Request() req: any, @Body() body: any) {
    return this.keys.rotate(req.user.userId, body, req.ip)
  }

  @Throttle({ default: { limit: 5, ttl: 60000 } })
  @Post(':keyId/revoke')
  revoke(@Request() req: any, @Param('keyId') keyId: string, @Body() body: any) {
    return this.keys.revoke(req.user.userId, keyId, body, req.ip)
  }

  @Throttle({ default: { limit: 10, ttl: 60000 } })
  @Post('backup')
  putBackup(@Request() req: any, @Body() body: any) {
    return this.keys.putBackup(req.user.userId, body, req.ip)
  }

  @Throttle({ default: { limit: 5, ttl: 60000 } })
  @Get('backup')
  getBackup(@Request() req: any) {
    return this.keys.getBackup(req.user.userId, req.ip)
  }

  @Get('users/:userId/active')
  getActive(@Request() req: any, @Param('userId') userId: string) {
    return this.keys.getActiveForUser(req.user.userId, userId)
  }

  @Get('conversations/:conversationId')
  forConversation(@Request() req: any, @Param('conversationId') id: string) {
    return this.keys.getForConversation(req.user.userId, id)
  }
}
