import { Controller, Get, Post, Patch, Delete, Param, Body, Query, Req, UseGuards, HttpCode } from '@nestjs/common'
import { AuthGuard } from '@nestjs/passport'
import { Throttle } from '@nestjs/throttler'
import { OrganizationsService } from './organizations.service.js'

@Controller('organizations')
@UseGuards(AuthGuard('jwt'))
@Throttle({ default: { limit: 120, ttl: 60000 } })
export class OrganizationsController {
  constructor(private svc: OrganizationsService) {}
  @Post() create(@Req() r: any, @Body() b: any) { return this.svc.create(r.user.userId, b, r.ip) }
  @Get() mine(@Req() r: any) { return this.svc.mine(r.user.userId) }
  // static paths first (must not be captured by :id)
  @Get('invitations/mine') myInvites(@Req() r: any) { return this.svc.myInvitations(r.user.userId) }
  @Post('invitations/:invId/accept') @HttpCode(200) accept(@Req() r: any, @Param('invId') i: string) { return this.svc.respond(r.user.userId, i, true, r.ip) }
  @Post('invitations/:invId/reject') @HttpCode(200) reject(@Req() r: any, @Param('invId') i: string) { return this.svc.respond(r.user.userId, i, false, r.ip) }

  @Get(':id') get(@Req() r: any, @Param('id') id: string) { return this.svc.get(id, r.user.userId) }
  @Patch(':id') update(@Req() r: any, @Param('id') id: string, @Body() b: any) { return this.svc.update(id, r.user.userId, b, r.ip) }
  @Get(':id/members') members(@Req() r: any, @Param('id') id: string) { return this.svc.members(id, r.user.userId) }
  @Patch(':id/members/:userId') role(@Req() r: any, @Param('id') id: string, @Param('userId') u: string, @Body() b: any) { return this.svc.setRole(id, r.user.userId, u, b?.role, r.ip) }
  @Delete(':id/members/:userId') remove(@Req() r: any, @Param('id') id: string, @Param('userId') u: string) { return this.svc.removeMember(id, r.user.userId, u, r.ip) }
  @Post(':id/invitations') invite(@Req() r: any, @Param('id') id: string, @Body() b: any) { return this.svc.invite(id, r.user.userId, b, r.ip) }
  @Get(':id/invitations') invites(@Req() r: any, @Param('id') id: string) { return this.svc.listInvitations(id, r.user.userId) }
  @Delete(':id/invitations/:invId') revoke(@Req() r: any, @Param('id') id: string, @Param('invId') i: string) { return this.svc.revokeInvitation(id, r.user.userId, i, r.ip) }
  @Post(':id/conversations') createConv(@Req() r: any, @Param('id') id: string, @Body() b: any) { return this.svc.createConversation(id, r.user.userId, b, r.ip) }
  @Get(':id/conversations') convs(@Req() r: any, @Param('id') id: string) { return this.svc.conversations(id, r.user.userId) }
  @Post(':id/conversations/:cid/members') addMember(@Req() r: any, @Param('id') id: string, @Param('cid') c: string, @Body() b: any) { return this.svc.addConversationMember(id, r.user.userId, c, b?.userId, r.ip) }
  @Get(':id/activity') activity(@Req() r: any, @Param('id') id: string, @Query('limit') l?: string) { return this.svc.activity(id, r.user.userId, Number(l) || 100) }
}
