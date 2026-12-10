import { Injectable, UnauthorizedException, ConflictException, BadRequestException, NotFoundException } from '@nestjs/common'
import { JwtService } from '@nestjs/jwt'
import { randomBytes } from 'crypto'
import { PrismaService } from '../prisma.service.js'
import { hashPassword, verifyPassword, burnPasswordCheck, assertAcceptablePassword } from '../common/password.js'
import { authConfig } from './auth.config.js'
import { signChallenge } from './totp.js'

export interface RequestContext { ip?: string; userAgent?: string }

const publicUser = (u: any) => ({ id: u.id, email: u.email, username: u.username, name: u.name, avatarUrl: u.avatarUrl ?? null, isVerified: !!u.isVerified })

@Injectable()
export class AuthService {
  constructor(private prisma: PrismaService, private jwtService: JwtService) {}

  // ── sessions ──────────────────────────────────────────────────────────
  async createSession(userId: string, ctx: RequestContext) {
    const cfg = authConfig()
    const session = await this.prisma.session.create({
      data: {
        userId,
        csrfToken: randomBytes(32).toString('base64url'),
        expiresAt: new Date(Date.now() + cfg.absoluteMs),
        ipAddress: ctx.ip?.slice(0, 64),
        userAgent: ctx.userAgent?.slice(0, 255),
      },
    })
    const token = this.jwtService.sign({ sub: userId, sid: session.id }, { expiresIn: Math.floor(cfg.absoluteMs / 1000) })
    return { token, session, maxAgeMs: cfg.absoluteMs }
  }

  /** Returns the live session or null. Enforces revocation, absolute expiry and the idle timeout (sliding). */
  async validateSession(sid: unknown, userId: unknown) {
    if (typeof sid !== 'string' || typeof userId !== 'string') return null
    const s = await this.prisma.session.findUnique({ where: { id: sid } })
    const now = Date.now(), cfg = authConfig()
    if (!s || s.userId !== userId || s.revokedAt || new Date(s.expiresAt).getTime() <= now) return null
    if (now - new Date(s.lastSeenAt).getTime() > cfg.idleMs) {
      await this.prisma.session.updateMany({ where: { id: sid, revokedAt: null }, data: { revokedAt: new Date(), revokedReason: 'IDLE_TIMEOUT' } })
      return null
    }
    if (now - new Date(s.lastSeenAt).getTime() > 30_000) {
      await this.prisma.session.updateMany({ where: { id: sid, revokedAt: null }, data: { lastSeenAt: new Date() } })
    }
    return s
  }

  /** Used by the CSRF guard (token comes straight from the cookie). */
  async sessionFromToken(token: string) {
    try {
      const p: any = this.jwtService.verify(token)
      return await this.validateSession(p.sid, p.sub)
    } catch { return null }
  }

  async revokeSession(userId: string, sessionId: string, reason = 'USER_REVOKED') {
    const r = await this.prisma.session.updateMany({ where: { id: sessionId, userId, revokedAt: null }, data: { revokedAt: new Date(), revokedReason: reason } })
    if (r.count === 0) throw new NotFoundException('Session not found')
    await this.prisma.auditLog.create({ data: { eventType: 'SESSION_REVOKED', userId, sessionId, reason } })
  }

  async revokeAllSessions(userId: string, reason: string, exceptSessionId?: string) {
    const r = await this.prisma.session.updateMany({
      where: { userId, revokedAt: null, ...(exceptSessionId ? { id: { not: exceptSessionId } } : {}) },
      data: { revokedAt: new Date(), revokedReason: reason },
    })
    return r.count
  }

  async listSessions(userId: string, currentSessionId: string) {
    const rows = await this.prisma.session.findMany({ where: { userId, revokedAt: null }, orderBy: { createdAt: 'desc' } })
    return rows.filter((s: any) => new Date(s.expiresAt) > new Date()).map((s: any) => ({
      id: s.id, createdAt: s.createdAt, lastSeenAt: s.lastSeenAt, expiresAt: s.expiresAt,
      ipAddress: s.ipAddress, userAgent: s.userAgent, current: s.id === currentSessionId,
    }))
  }

  async sessionInfo(userId: string, sessionId: string) {
    const [user, s] = await Promise.all([
      this.prisma.user.findUnique({ where: { id: userId } }),
      this.prisma.session.findUnique({ where: { id: sessionId } }),
    ])
    if (!user || !s) throw new UnauthorizedException()
    return { user: publicUser(user), csrfToken: s.csrfToken, expiresAt: s.expiresAt }
  }

  // ── registration / login ──────────────────────────────────────────────
  async register(email: string, username: string, passwordPlain: string, name: string, ctx: RequestContext = {}) {
    if (!email || typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 255) throw new BadRequestException('Invalid email address format')
    if (!username || typeof username !== 'string' || !/^[a-zA-Z0-9_-]{3,30}$/.test(username)) {
      throw new BadRequestException('Username must be 3-30 characters and contain only letters, numbers, underscores, or hyphens')
    }
    try { assertAcceptablePassword(passwordPlain, { email, username }) } catch (e: any) { throw new BadRequestException(e.message) }
    const trimmedName = typeof name === 'string' ? name.trim() : ''
    if (!trimmedName || trimmedName.length > 100) throw new BadRequestException('Name must be between 1 and 100 characters')

    const normalizedEmail = email.toLowerCase().trim(), normalizedUsername = username.toLowerCase().trim()
    // NOTE (known limitation, documented): without email verification, "already in use" is observable at registration.
    if (await this.prisma.user.findUnique({ where: { email: normalizedEmail } })) throw new ConflictException('Email already in use')
    if (await this.prisma.user.findUnique({ where: { username: normalizedUsername } })) throw new ConflictException('Username already taken')

    const user = await this.prisma.user.create({
      data: { email: normalizedEmail, username: normalizedUsername, passwordHash: await hashPassword(passwordPlain), name: trimmedName },
    })
    const s = await this.createSession(user.id, ctx)
    await this.prisma.auditLog.create({ data: { eventType: 'USER_REGISTERED', userId: user.id, sessionId: s.session.id, ipAddress: ctx.ip } })
    return { ...s, user: publicUser(user) }
  }

  async login(email: string, passwordPlain: string, ctx: RequestContext = {}) {
    if (!email || !passwordPlain || typeof email !== 'string' || typeof passwordPlain !== 'string' || passwordPlain.length > 128 || email.length > 255) {
      throw new BadRequestException('Email and password are required')
    }
    const cfg = authConfig()
    const user = await this.prisma.user.findUnique({ where: { email: email.toLowerCase().trim() } })
    const locked = user?.lockedUntil && new Date(user.lockedUntil).getTime() > Date.now()

    if (!user || !user.isActive || locked) {
      await burnPasswordCheck(passwordPlain) // same cost as a real check; identical external response
      await this.prisma.auditLog.create({
        data: { eventType: 'AUTH_LOGIN_FAILED', userId: user?.id, reason: !user ? 'Unknown account' : locked ? 'Account temporarily locked' : 'Inactive account', ipAddress: ctx.ip },
      })
      throw new UnauthorizedException('Invalid credentials')
    }

    const { ok, needsRehash } = await verifyPassword(user.passwordHash, passwordPlain)
    if (!ok) {
      const updated = await this.prisma.user.update({ where: { id: user.id }, data: { failedLogins: { increment: 1 } } })
      let reason = 'Incorrect password attempt'
      if (updated.failedLogins >= cfg.maxFailedLogins) {
        // exponential back-off: 1, 2, 4 ... capped at 60 minutes
        const minutes = Math.min(2 ** (updated.failedLogins - cfg.maxFailedLogins), 60)
        await this.prisma.user.update({ where: { id: user.id }, data: { lockedUntil: new Date(Date.now() + minutes * 60_000) } })
        reason = `Incorrect password; account locked for ${minutes} min after ${updated.failedLogins} failures`
      }
      await this.prisma.auditLog.create({ data: { eventType: 'AUTH_LOGIN_FAILED', userId: user.id, reason, ipAddress: ctx.ip } })
      throw new UnauthorizedException('Invalid credentials')
    }

    if ((user as any).totpEnabledAt) {
      // Second factor required: no session yet. The challenge only proves the password step succeeded (5 min, HMAC-signed).
      if (needsRehash) await this.prisma.user.update({ where: { id: user.id }, data: { passwordHash: await hashPassword(passwordPlain) } })
      await this.prisma.auditLog.create({ data: { eventType: 'AUTH_MFA_CHALLENGE', userId: user.id, ipAddress: ctx.ip } })
      return { mfaRequired: true as const, mfaToken: signChallenge(user.id) }
    }
    await this.prisma.user.update({
      where: { id: user.id },
      data: { failedLogins: 0, lockedUntil: null, isOnline: true, lastSeenAt: new Date(), ...(needsRehash ? { passwordHash: await hashPassword(passwordPlain) } : {}) },
    })
    const s = await this.createSession(user.id, ctx)
    await this.prisma.auditLog.create({ data: { eventType: 'USER_LOGIN', userId: user.id, sessionId: s.session.id, ipAddress: ctx.ip, reason: needsRehash ? 'password hash upgraded to Argon2id' : undefined } })
    return { ...s, user: publicUser(user) }
  }

  /** Completes a login after a successful second factor. */
  async completeMfaLogin(userId: string, ctx: RequestContext) {
    const user = await this.prisma.user.findUnique({ where: { id: userId } })
    if (!user || !user.isActive) throw new UnauthorizedException('Invalid credentials')
    await this.prisma.user.update({ where: { id: userId }, data: { failedLogins: 0, lockedUntil: null, isOnline: true, lastSeenAt: new Date() } })
    const s = await this.createSession(userId, ctx)
    await this.prisma.auditLog.create({ data: { eventType: 'USER_LOGIN', userId, sessionId: s.session.id, ipAddress: ctx.ip, reason: 'mfa' } })
    return { ...s, user: publicUser(user) }
  }

  async logout(userId: string, sessionId: string) {
    await this.prisma.session.updateMany({ where: { id: sessionId, userId, revokedAt: null }, data: { revokedAt: new Date(), revokedReason: 'LOGOUT' } })
    const remaining = await this.prisma.session.count({ where: { userId, revokedAt: null, expiresAt: { gt: new Date() } } })
    if (remaining === 0) await this.prisma.user.update({ where: { id: userId }, data: { isOnline: false, lastSeenAt: new Date() } })
    await this.prisma.auditLog.create({ data: { eventType: 'USER_LOGOUT', userId, sessionId } })
    return { message: 'Logged out' }
  }

  /** Re-authentication gate (current password) shared by sensitive actions; failures count toward the account lockout. */
  async reauthenticate(userId: string, password: unknown, ctx: RequestContext) {
    if (typeof password !== 'string' || !password || password.length > 128) throw new BadRequestException('Current password is required')
    const user = await this.prisma.user.findUnique({ where: { id: userId } })
    if (!user || !user.isActive) throw new UnauthorizedException()
    const { ok } = await verifyPassword(user.passwordHash, password)
    if (!ok) {
      const u = await this.prisma.user.update({ where: { id: userId }, data: { failedLogins: { increment: 1 } } })
      if (u.failedLogins >= authConfig().maxFailedLogins) await this.prisma.user.update({ where: { id: userId }, data: { lockedUntil: new Date(Date.now() + 60_000) } })
      await this.prisma.auditLog.create({ data: { eventType: 'AUTH_REAUTH_FAILED', userId, ipAddress: ctx.ip } })
      throw new UnauthorizedException('Password confirmation failed')
    }
    return user
  }

  /** Changes the password, revokes EVERY session (including this one) and issues a fresh session to the caller. */
  async changePassword(userId: string, currentPassword: unknown, newPassword: unknown, ctx: RequestContext = {}) {
    const user = await this.reauthenticate(userId, currentPassword, ctx)
    try { assertAcceptablePassword(newPassword, { email: user.email, username: user.username }) } catch (e: any) { throw new BadRequestException(e.message) }
    if (newPassword === currentPassword) throw new BadRequestException('New password must differ from the current password')
    await this.prisma.user.update({ where: { id: userId }, data: { passwordHash: await hashPassword(newPassword as string), passwordChangedAt: new Date(), failedLogins: 0, lockedUntil: null } })
    const revoked = await this.revokeAllSessions(userId, 'PASSWORD_CHANGED')
    const s = await this.createSession(userId, ctx)
    await this.prisma.auditLog.create({ data: { eventType: 'PASSWORD_CHANGED', userId, sessionId: s.session.id, ipAddress: ctx.ip, reason: `${revoked} session(s) revoked` } })
    return { ...s, user: publicUser(user) }
  }

  /** Deactivation: login and every existing session stop working immediately. Data erasure follows docs/PRIVACY policy. */
  async deactivateAccount(userId: string, password: unknown, ctx: RequestContext = {}) {
    await this.reauthenticate(userId, password, ctx)
    await this.prisma.user.update({ where: { id: userId }, data: { isActive: false, isOnline: false } })
    const revoked = await this.revokeAllSessions(userId, 'ACCOUNT_DEACTIVATED')
    await this.prisma.auditLog.create({ data: { eventType: 'ACCOUNT_DEACTIVATED', userId, ipAddress: ctx.ip, reason: `${revoked} session(s) revoked` } })
    return { message: 'Account deactivated' }
  }

  async getProfile(userId: string) {
    const user = await this.prisma.user.findUnique({
      where: { id: userId },
      select: { id: true, email: true, username: true, name: true, avatarUrl: true, isOnline: true, lastSeenAt: true, isVerified: true, createdAt: true },
    })
    if (!user) throw new UnauthorizedException()
    return user
  }
}
