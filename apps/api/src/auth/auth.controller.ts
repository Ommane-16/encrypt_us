import { Controller, Post, Get, Delete, Body, Param, HttpCode, HttpStatus, UseGuards, Req, Res } from '@nestjs/common'
import { AuthService, type RequestContext } from './auth.service.js'
import { AccountSecurityService } from './account-security.service.js'
import { AuthGuard } from '@nestjs/passport'
import { Throttle } from '@nestjs/throttler'
import { cookieOptions, sessionCookieName } from './auth.config.js'

const ctxOf = (req: any): RequestContext => ({ ip: req.ip, userAgent: req.headers['user-agent'] }) // req.ip honours the configured trust-proxy setting

@Controller('auth')
export class AuthController {
  constructor(private authService: AuthService, private security: AccountSecurityService) {}

  private setSession(res: any, r: { token: string; maxAgeMs: number; session: any; user: any }) {
    res.cookie(sessionCookieName(), r.token, cookieOptions(r.maxAgeMs))
    res.set('Cache-Control', 'no-store')
    return { user: r.user, csrfToken: r.session.csrfToken, expiresAt: r.session.expiresAt }
  }

  @Throttle({ default: { limit: 10, ttl: 60000 } })
  @Post('register')
  async register(@Body() b: { email: string; username: string; password: string; name: string }, @Req() req: any, @Res({ passthrough: true }) res: any) {
    const r = await this.authService.register(b?.email, b?.username, b?.password, b?.name, ctxOf(req))
    this.security.sendVerification(r.user.id, req.ip).catch(() => undefined) // best effort: registration must not fail because mail is down
    return this.setSession(res, r)
  }

  @Throttle({ default: { limit: 10, ttl: 60000 } })
  @HttpCode(HttpStatus.OK)
  @Post('login')
  async login(@Body() b: { email: string; password: string }, @Req() req: any, @Res({ passthrough: true }) res: any) {
    const r = await this.authService.login(b?.email, b?.password, ctxOf(req))
    if ('mfaRequired' in r) return { mfaRequired: true, mfaToken: r.mfaToken } // no cookie until the second factor is verified
    return this.setSession(res, r)
  }

  @UseGuards(AuthGuard('jwt'))
  @HttpCode(HttpStatus.OK)
  @Post('logout')
  async logout(@Req() req: any, @Res({ passthrough: true }) res: any) {
    res.clearCookie(sessionCookieName(), cookieOptions())
    return this.authService.logout(req.user.userId, req.user.sessionId)
  }

  @UseGuards(AuthGuard('jwt'))
  @HttpCode(HttpStatus.OK)
  @Post('logout-all')
  async logoutAll(@Req() req: any, @Res({ passthrough: true }) res: any) {
    const n = await this.authService.revokeAllSessions(req.user.userId, 'LOGOUT_ALL')
    res.clearCookie(sessionCookieName(), cookieOptions())
    return { revoked: n }
  }

  /** Boot call for the SPA: who am I + the CSRF token for this session. */
  @UseGuards(AuthGuard('jwt'))
  @Get('session')
  async session(@Req() req: any, @Res({ passthrough: true }) res: any) {
    res.set('Cache-Control', 'no-store')
    return this.authService.sessionInfo(req.user.userId, req.user.sessionId)
  }

  @UseGuards(AuthGuard('jwt'))
  @Get('sessions')
  async sessions(@Req() req: any) {
    return this.authService.listSessions(req.user.userId, req.user.sessionId)
  }

  @UseGuards(AuthGuard('jwt'))
  @Delete('sessions/:id')
  async revoke(@Req() req: any, @Param('id') id: string) {
    await this.authService.revokeSession(req.user.userId, id)
    return { revoked: true }
  }

  @Throttle({ default: { limit: 5, ttl: 60000 } })
  @UseGuards(AuthGuard('jwt'))
  @HttpCode(HttpStatus.OK)
  @Post('change-password')
  async changePassword(@Body() b: { currentPassword: string; newPassword: string }, @Req() req: any, @Res({ passthrough: true }) res: any) {
    return this.setSession(res, await this.authService.changePassword(req.user.userId, b?.currentPassword, b?.newPassword, ctxOf(req)))
  }

  @Throttle({ default: { limit: 5, ttl: 60000 } })
  @UseGuards(AuthGuard('jwt'))
  @HttpCode(HttpStatus.OK)
  @Post('deactivate')
  async deactivate(@Body() b: { password: string }, @Req() req: any, @Res({ passthrough: true }) res: any) {
    const r = await this.authService.deactivateAccount(req.user.userId, b?.password, ctxOf(req))
    res.clearCookie(sessionCookieName(), cookieOptions())
    return r
  }

  @UseGuards(AuthGuard('jwt'))
  @Get('profile')
  async profile(@Req() req: any) {
    return this.authService.getProfile(req.user.userId)
  }

  // ── email verification / password reset (public where the user cannot be logged in) ──
  @UseGuards(AuthGuard('jwt')) @HttpCode(HttpStatus.OK) @Throttle({ default: { limit: 5, ttl: 60000 } }) @Post('email/send-verification')
  sendVerification(@Req() req: any) { return this.security.sendVerification(req.user.userId, req.ip) }
  @HttpCode(HttpStatus.OK) @Throttle({ default: { limit: 10, ttl: 60000 } }) @Post('email/verify')
  verifyEmail(@Body() b: any, @Req() req: any) { return this.security.verifyEmail(b?.token, req.ip) }
  @HttpCode(HttpStatus.ACCEPTED) @Throttle({ default: { limit: 5, ttl: 60000 } }) @Post('password/forgot')
  forgot(@Body() b: any, @Req() req: any) { return this.security.forgotPassword(b?.email, req.ip) }
  @HttpCode(HttpStatus.OK) @Throttle({ default: { limit: 10, ttl: 60000 } }) @Post('password/reset')
  reset(@Body() b: any, @Req() req: any) { return this.security.resetPassword(b?.token, b?.newPassword, req.ip) }

  // ── MFA (TOTP) ──
  @UseGuards(AuthGuard('jwt')) @Get('mfa/status')
  mfaStatus(@Req() req: any) { return this.security.mfaStatus(req.user.userId) }
  @UseGuards(AuthGuard('jwt')) @HttpCode(HttpStatus.OK) @Throttle({ default: { limit: 10, ttl: 60000 } }) @Post('mfa/setup')
  mfaSetup(@Req() req: any, @Body() b: any) { return this.security.mfaSetup(req.user.userId, b?.password, ctxOf(req)) }
  @UseGuards(AuthGuard('jwt')) @HttpCode(HttpStatus.OK) @Throttle({ default: { limit: 10, ttl: 60000 } }) @Post('mfa/enable')
  mfaEnable(@Req() req: any, @Body() b: any) { return this.security.mfaEnable(req.user.userId, b?.code, ctxOf(req)) }
  @UseGuards(AuthGuard('jwt')) @HttpCode(HttpStatus.OK) @Throttle({ default: { limit: 10, ttl: 60000 } }) @Post('mfa/disable')
  mfaDisable(@Req() req: any, @Body() b: any) { return this.security.mfaDisable(req.user.userId, b?.password, b?.code, ctxOf(req)) }
  @UseGuards(AuthGuard('jwt')) @HttpCode(HttpStatus.OK) @Throttle({ default: { limit: 10, ttl: 60000 } }) @Post('mfa/recovery-codes')
  mfaCodes(@Req() req: any, @Body() b: any) { return this.security.regenerateRecoveryCodes(req.user.userId, b?.password, b?.code, ctxOf(req)) }
  @HttpCode(HttpStatus.OK) @Throttle({ default: { limit: 10, ttl: 60000 } }) @Post('mfa/verify')
  async mfaVerify(@Body() b: any, @Req() req: any, @Res({ passthrough: true }) res: any) {
    return this.setSession(res, await this.security.mfaLogin(b?.mfaToken, b?.code, b?.recoveryCode, ctxOf(req)))
  }
}
