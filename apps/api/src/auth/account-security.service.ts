import { BadRequestException, ConflictException, ForbiddenException, Injectable, UnauthorizedException } from '@nestjs/common'
import { PrismaService } from '../prisma.service.js'
import { AuthService, type RequestContext } from './auth.service.js'
import { Mailer } from './mailer.js'
import { hashPassword, assertAcceptablePassword } from '../common/password.js'
import { authConfig } from './auth.config.js'
import { newSecret, openSecret, sealSecret, verifyTotp, otpauthUri, base32, readChallenge, sha256, randomToken, newRecoveryCode } from './totp.js'

const HOUR = 3600_000
const baseUrl = () => (process.env.APP_BASE_URL || 'http://localhost:3001').replace(/\/$/, '')

/**
 * Email verification, password reset and TOTP MFA.
 *  - Tokens are random 256-bit values, stored only as SHA-256, single use, short-lived; links carry the token in the URL FRAGMENT
 *    so it is not sent to servers, proxies or Referer headers.
 *  - Password reset never touches E2EE keys (those are protected by the separate recovery passphrase), and it does NOT bypass MFA.
 *  - "Forgot password" answers identically for known/unknown addresses.
 */
@Injectable()
export class AccountSecurityService {
  constructor(private prisma: PrismaService, private auth: AuthService, private mailer: Mailer) {}
  private audit(type: string, userId: string | undefined, ip: string | undefined, reason?: string) { return this.prisma.auditLog.create({ data: { eventType: type, userId, ipAddress: ip, reason } }) }

  private async issue(userId: string, purpose: 'EMAIL_VERIFY' | 'PASSWORD_RESET', ttlMs: number) {
    const token = randomToken()
    await this.prisma.$transaction(async (tx: any) => {
      await tx.authToken.updateMany({ where: { userId, purpose, usedAt: null }, data: { usedAt: new Date() } }) // newest token wins
      await tx.authToken.create({ data: { userId, purpose, tokenHash: sha256(token), expiresAt: new Date(Date.now() + ttlMs) } })
    })
    return token
  }
  private async redeem(token: unknown, purpose: 'EMAIL_VERIFY' | 'PASSWORD_RESET') {
    if (typeof token !== 'string' || token.length < 20 || token.length > 200) throw new BadRequestException('Invalid or expired link')
    const r = await this.prisma.authToken.updateMany({ where: { tokenHash: sha256(token), purpose, usedAt: null, expiresAt: { gt: new Date() } }, data: { usedAt: new Date() } }) // atomic claim
    if (r.count !== 1) throw new BadRequestException('Invalid or expired link')
    return (await this.prisma.authToken.findUnique({ where: { tokenHash: sha256(token) } }))!.userId
  }

  // ── email verification ──
  async sendVerification(userId: string, ip?: string) {
    const u = await this.prisma.user.findUnique({ where: { id: userId } })
    if (!u) throw new UnauthorizedException()
    if (u.isVerified) return { sent: false, alreadyVerified: true }
    const recent = await this.prisma.authToken.count({ where: { userId, purpose: 'EMAIL_VERIFY', createdAt: { gt: new Date(Date.now() - HOUR) } } })
    if (recent >= 5) throw new ConflictException('Too many verification emails requested; try again later')
    const token = await this.issue(userId, 'EMAIL_VERIFY', 24 * HOUR)
    await this.mailer.send({ to: u.email, subject: 'Verify your EncryptUs email address', text: `Open this link to verify your email address (valid 24 hours):\n${baseUrl()}/verify-email#token=${token}\n\nIf you did not create an account, ignore this message.` })
    await this.audit('EMAIL_VERIFICATION_SENT', userId, ip)
    return { sent: true }
  }
  async verifyEmail(token: unknown, ip?: string) {
    const userId = await this.redeem(token, 'EMAIL_VERIFY')
    await this.prisma.user.update({ where: { id: userId }, data: { isVerified: true } })
    await this.audit('EMAIL_VERIFIED', userId, ip)
    return { verified: true }
  }

  // ── password reset ──
  async forgotPassword(email: unknown, ip?: string) {
    const generic = { message: 'If that address belongs to an account, a reset link has been sent.' }
    if (typeof email !== 'string' || email.length > 255) return generic
    const u = await this.prisma.user.findUnique({ where: { email: email.toLowerCase().trim() } })
    if (!u || !u.isActive) { await this.audit('PASSWORD_RESET_REQUESTED', undefined, ip, 'unknown or inactive account'); return generic }
    const recent = await this.prisma.authToken.count({ where: { userId: u.id, purpose: 'PASSWORD_RESET', createdAt: { gt: new Date(Date.now() - HOUR) } } })
    if (recent < 5) {
      const token = await this.issue(u.id, 'PASSWORD_RESET', HOUR)
      await this.mailer.send({ to: u.email, subject: 'Reset your EncryptUs password', text: `Open this link to choose a new password (valid 1 hour):\n${baseUrl()}/reset-password#token=${token}\n\nYour encrypted files stay protected by your recovery passphrase; resetting the password does not change it. If you did not request this, ignore this message.` })
    }
    await this.audit('PASSWORD_RESET_REQUESTED', u.id, ip)
    return generic
  }
  async resetPassword(token: unknown, newPassword: unknown, ip?: string) {
    if (typeof newPassword !== 'string') throw new BadRequestException('A new password is required')
    // Validate the password BEFORE spending the single-use token.
    const probe = typeof token === 'string' ? await this.prisma.authToken.findUnique({ where: { tokenHash: sha256(token) } }) : null
    const who = probe ? await this.prisma.user.findUnique({ where: { id: probe.userId } }) : null
    try { assertAcceptablePassword(newPassword, { email: who?.email ?? '', username: who?.username ?? '' }) } catch (e: any) { throw new BadRequestException(e.message) }
    const userId = await this.redeem(token, 'PASSWORD_RESET')
    await this.prisma.user.update({ where: { id: userId }, data: { passwordHash: await hashPassword(newPassword), passwordChangedAt: new Date(), failedLogins: 0, lockedUntil: null } })
    const revoked = await this.auth.revokeAllSessions(userId, 'PASSWORD_RESET')
    await this.audit('PASSWORD_RESET_COMPLETED', userId, ip, `${revoked} session(s) revoked`)
    return { reset: true }
  }

  // ── TOTP ──
  async mfaStatus(userId: string) {
    const u: any = await this.prisma.user.findUnique({ where: { id: userId } })
    return { enabled: !!u?.totpEnabledAt, pendingSetup: !!u?.totpSecretEnc && !u?.totpEnabledAt, recoveryCodesLeft: u?.totpEnabledAt ? await this.prisma.mfaRecoveryCode.count({ where: { userId, usedAt: null } }) : 0 }
  }
  async mfaSetup(userId: string, password: unknown, ctx: RequestContext) {
    const u: any = await this.auth.reauthenticate(userId, password, ctx)
    if (u.totpEnabledAt) throw new ConflictException('MFA is already enabled')
    const secret = newSecret()
    await this.prisma.user.update({ where: { id: userId }, data: { totpSecretEnc: sealSecret(secret), totpLastStep: null } as any })
    await this.audit('MFA_SETUP_STARTED', userId, ctx.ip)
    return { secret: base32(secret), otpauthUri: otpauthUri(secret, u.email) }
  }
  private async freshRecoveryCodes(tx: any, userId: string) {
    await tx.mfaRecoveryCode.deleteMany({ where: { userId } })
    const codes = Array.from({ length: 10 }, newRecoveryCode)
    await tx.mfaRecoveryCode.createMany({ data: codes.map((c) => ({ userId, codeHash: sha256(c) })) })
    return codes
  }
  /** Checks a TOTP code against the stored secret with replay protection; returns true and records the step on success. */
  private async checkTotp(u: any, code: unknown): Promise<boolean> {
    if (!u.totpSecretEnc || typeof code !== 'string') return false
    const step = verifyTotp(openSecret(u.totpSecretEnc), code.replace(/\s/g, ''))
    if (step === null) return false
    // single atomic conditional update: a code (step) can be used once
    const r = await this.prisma.user.updateMany({ where: { id: u.id, OR: [{ totpLastStep: null }, { totpLastStep: { lt: BigInt(step) } }] } as any, data: { totpLastStep: BigInt(step) } as any })
    return r.count === 1
  }
  async mfaEnable(userId: string, code: unknown, ctx: RequestContext) {
    const u: any = await this.prisma.user.findUnique({ where: { id: userId } })
    if (!u?.totpSecretEnc) throw new BadRequestException('Start MFA setup first')
    if (u.totpEnabledAt) throw new ConflictException('MFA is already enabled')
    if (!(await this.checkTotp(u, code))) throw new BadRequestException('That code is not valid')
    const codes = await this.prisma.$transaction(async (tx: any) => {
      await tx.user.update({ where: { id: userId }, data: { totpEnabledAt: new Date() } })
      return this.freshRecoveryCodes(tx, userId)
    })
    await this.audit('MFA_ENABLED', userId, ctx.ip)
    return { enabled: true, recoveryCodes: codes } // shown ONCE; only hashes are stored
  }
  private async requirePasswordAndSecondFactor(userId: string, password: unknown, code: unknown, ctx: RequestContext) {
    const u: any = await this.auth.reauthenticate(userId, password, ctx)
    if (!u.totpEnabledAt) throw new BadRequestException('MFA is not enabled')
    if (!(await this.checkTotp(u, code))) { await this.countFailure(u.id, ctx.ip); throw new UnauthorizedException('That code is not valid') }
    return u
  }
  async mfaDisable(userId: string, password: unknown, code: unknown, ctx: RequestContext) {
    await this.requirePasswordAndSecondFactor(userId, password, code, ctx)
    await this.prisma.$transaction(async (tx: any) => { await tx.user.update({ where: { id: userId }, data: { totpSecretEnc: null, totpEnabledAt: null, totpLastStep: null } }); await tx.mfaRecoveryCode.deleteMany({ where: { userId } }) })
    await this.audit('MFA_DISABLED', userId, ctx.ip)
    return { enabled: false }
  }
  async regenerateRecoveryCodes(userId: string, password: unknown, code: unknown, ctx: RequestContext) {
    await this.requirePasswordAndSecondFactor(userId, password, code, ctx)
    const codes = await this.prisma.$transaction((tx: any) => this.freshRecoveryCodes(tx, userId))
    await this.audit('MFA_RECOVERY_CODES_REGENERATED', userId, ctx.ip)
    return { recoveryCodes: codes }
  }

  private async countFailure(userId: string, ip?: string) {
    const u = await this.prisma.user.update({ where: { id: userId }, data: { failedLogins: { increment: 1 } } })
    const cfg = authConfig()
    if (u.failedLogins >= cfg.maxFailedLogins) await this.prisma.user.update({ where: { id: userId }, data: { lockedUntil: new Date(Date.now() + Math.min(2 ** (u.failedLogins - cfg.maxFailedLogins), 60) * 60_000) } })
    await this.audit('AUTH_MFA_FAILED', userId, ip)
  }

  /** Second step of login: TOTP code or one-time recovery code, redeemed against the password-step challenge. */
  async mfaLogin(mfaToken: unknown, code: unknown, recoveryCode: unknown, ctx: RequestContext) {
    const userId = readChallenge(mfaToken)
    const fail = () => new UnauthorizedException('Invalid or expired verification')
    if (!userId) throw fail()
    const u: any = await this.prisma.user.findUnique({ where: { id: userId } })
    const locked = u?.lockedUntil && new Date(u.lockedUntil).getTime() > Date.now()
    if (!u || !u.isActive || !u.totpEnabledAt || locked) throw fail()
    let ok = false
    if (typeof recoveryCode === 'string' && recoveryCode) {
      const r = await this.prisma.mfaRecoveryCode.updateMany({ where: { userId, codeHash: sha256(recoveryCode.trim().toLowerCase()), usedAt: null }, data: { usedAt: new Date() } }) // atomic one-time use
      ok = r.count === 1
      if (ok) await this.audit('MFA_RECOVERY_CODE_USED', userId, ctx.ip)
    } else ok = await this.checkTotp(u, code)
    if (!ok) { await this.countFailure(userId, ctx.ip); throw fail() }
    return this.auth.completeMfaLogin(userId, ctx)
  }
}
void ForbiddenException
