import { Controller, Get, Patch, Post, Param, Body, Query, Req, UseGuards } from '@nestjs/common'
import { AuthGuard } from '@nestjs/passport'
import { Throttle } from '@nestjs/throttler'
import { AdminGuard } from './admin.guard.js'
import { AdminService } from './admin.service.js'

/** Administrator API. Auth (cookie session) + CSRF/Origin apply as everywhere; the role is checked on the server on every call. */
@Controller('admin')
@UseGuards(AuthGuard('jwt'), AdminGuard)
@Throttle({ default: { limit: 120, ttl: 60000 } })
export class AdminController {
  constructor(private svc: AdminService) {}
  @Get('overview') overview(@Req() r: any) { return this.svc.overview(r.user.userId) }
  @Get('health') health() { return this.svc.health() }
  @Get('users') users(@Query() q: any) { return this.svc.users(q) }
  @Patch('users/:id/status') status(@Req() r: any, @Param('id') id: string, @Body() b: any) { return this.svc.setStatus(r.user.userId, id, b?.isActive, r.ip) }
  @Post('users/:id/revoke-sessions') revoke(@Req() r: any, @Param('id') id: string) { return this.svc.revokeSessions(r.user.userId, id, r.ip) }
  @Get('organizations') orgs(@Query('limit') l: unknown) { return this.svc.organizations(l) }
  @Get('security-events') sec(@Query('limit') l: unknown) { return this.svc.securityEvents(l) }
  @Get('config') config() { return this.svc.config() }
  @Get('audit') audit(@Query() q: any) { return this.svc.auditEvents(q) }
  @Post('audit/verify') verify(@Req() r: any) { return this.svc.verifyAudit(r.user.userId, r.ip) }
}
