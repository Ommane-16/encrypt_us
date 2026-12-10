import { BadRequestException, ConflictException, Injectable, NotFoundException } from '@nestjs/common'
import { PrismaService } from '../prisma.service.js'
import { AuditIntegrity } from '../audit/audit-integrity.js'
import { UUID_RE } from '../common/validation.js'
import { authConfig } from '../auth/auth.config.js'

const clampLimit = (n: unknown, def = 50) => { const v = Number(n); return Number.isInteger(v) && v >= 1 ? Math.min(v, 200) : def }

/**
 * Administrative read/write operations. By construction this service can only return account metadata, counts, storage sizes and
 * audit events. It has no code path that returns message bodies, media content/ciphertext, filenames, wrapped keys or key backups.
 */
@Injectable()
export class AdminService {
  constructor(private prisma: PrismaService) {}
  private exec = (sql: string, p: any[]) => (this.prisma as any).$queryRawUnsafe(sql, ...p)

  private audit(adminId: string, type: string, reason: string, ip?: string) {
    return this.prisma.auditLog.create({ data: { eventType: type, userId: adminId, reason, ipAddress: ip } })
  }

  async overview(adminId: string) {
    const [users, active, admins, orgs, conversations, mediaLive, sessions, openUploads] = await Promise.all([
      this.prisma.user.count(), this.prisma.user.count({ where: { isActive: true } }), this.prisma.user.count({ where: { role: 'ADMIN' } as any }),
      this.prisma.organization.count(), this.prisma.conversation.count(),
      this.prisma.media.count({ where: { storagePath: { not: 'deleted' } } }),
      this.prisma.session.count({ where: { revokedAt: null, expiresAt: { gt: new Date() } } }),
      this.prisma.uploadSession.count({ where: { status: { in: ['OPEN', 'ASSEMBLING'] }, expiresAt: { gt: new Date() } } }),
    ])
    const bytes = await this.exec(`SELECT COALESCE(SUM("ciphertextSize") FILTER (WHERE status='ATTACHED'),0)::text AS stored, COALESCE(SUM("ciphertextSize") FILTER (WHERE status IN ('OPEN','ASSEMBLING','COMPLETE') AND "expiresAt" > now()),0)::text AS inflight FROM "UploadSession"`, [])
    const head = await new AuditIntegrity(this.exec).head()
    void adminId
    return {
      users: { total: users, active, admins }, organizations: orgs, conversations, media: mediaLive, activeSessions: sessions, openUploads,
      storage: { storedCiphertextBytes: Number(bytes[0].stored), inFlightCiphertextBytes: Number(bytes[0].inflight) },
      audit: { events: head.count, headSeq: head.seq },
    }
  }

  async users(q: { search?: string; limit?: unknown; cursor?: string }) {
    const limit = clampLimit(q.limit)
    const where: any = {}
    if (q.search) { const s = String(q.search).slice(0, 100); where.OR = [{ email: { contains: s, mode: 'insensitive' } }, { username: { contains: s, mode: 'insensitive' } }, { name: { contains: s, mode: 'insensitive' } }] }
    const rows = await this.prisma.user.findMany({
      where, take: limit + 1, orderBy: [{ createdAt: 'desc' }, { id: 'asc' }], ...(q.cursor && UUID_RE.test(q.cursor) ? { cursor: { id: q.cursor }, skip: 1 } : {}),
      select: { id: true, email: true, username: true, name: true, isActive: true, isVerified: true, createdAt: true, lastSeenAt: true, failedLogins: true, lockedUntil: true, role: true } as any,
    })
    const page = rows.slice(0, limit)
    const usage = page.length ? await this.exec(`SELECT "ownerId", COALESCE(SUM("ciphertextSize"),0)::text AS bytes, COUNT(*)::int AS files FROM "UploadSession" WHERE status='ATTACHED' AND "ownerId" = ANY($1::text[]) GROUP BY "ownerId"`, [page.map((u: any) => u.id)]) : []
    const by = new Map<string, any>(usage.map((u: any) => [u.ownerId, u]))
    return { users: page.map((u: any) => ({ ...u, storageBytes: Number(by.get(u.id)?.bytes ?? 0), files: by.get(u.id)?.files ?? 0 })), nextCursor: rows.length > limit ? page[page.length - 1].id : null }
  }

  /** Deactivating revokes every session at once. Admins cannot deactivate themselves or the last active admin. */
  async setStatus(adminId: string, targetId: string, isActive: unknown, ip?: string) {
    if (!UUID_RE.test(targetId)) throw new NotFoundException('User not found')
    if (typeof isActive !== 'boolean') throw new BadRequestException('isActive must be a boolean')
    const t: any = await this.prisma.user.findUnique({ where: { id: targetId } })
    if (!t) throw new NotFoundException('User not found')
    if (!isActive && targetId === adminId) throw new ConflictException('You cannot deactivate your own account')
    if (!isActive && t.role === 'ADMIN') {
      const others = await this.prisma.user.count({ where: { role: 'ADMIN', isActive: true, id: { not: targetId } } as any })
      if (others === 0) throw new ConflictException('Cannot deactivate the last active administrator')
    }
    await this.prisma.$transaction(async (tx: any) => {
      await tx.user.update({ where: { id: targetId }, data: { isActive, ...(isActive ? {} : { isOnline: false }) } })
      if (!isActive) await tx.session.updateMany({ where: { userId: targetId, revokedAt: null }, data: { revokedAt: new Date(), revokedReason: 'ADMIN_DEACTIVATED' } })
      await tx.auditLog.create({ data: { eventType: isActive ? 'ADMIN_USER_ACTIVATED' : 'ADMIN_USER_DEACTIVATED', userId: adminId, reason: `target=${targetId}`, ipAddress: ip } })
    })
    return { id: targetId, isActive }
  }

  async revokeSessions(adminId: string, targetId: string, ip?: string) {
    if (!UUID_RE.test(targetId) || !(await this.prisma.user.findUnique({ where: { id: targetId }, select: { id: true } }))) throw new NotFoundException('User not found')
    const r = await this.prisma.session.updateMany({ where: { userId: targetId, revokedAt: null }, data: { revokedAt: new Date(), revokedReason: 'ADMIN_REVOKED' } })
    await this.audit(adminId, 'ADMIN_SESSIONS_REVOKED', `target=${targetId} count=${r.count}`, ip)
    return { revoked: r.count }
  }

  async organizations(limit?: unknown) {
    const rows = await this.prisma.organization.findMany({ take: clampLimit(limit), orderBy: { createdAt: 'desc' }, include: { _count: { select: { members: true } } } } as any)
    return { organizations: rows.map((o: any) => ({ id: o.id, name: o.name, createdAt: o.createdAt, members: o._count?.members ?? 0 })) }
  }

  async auditEvents(q: { type?: string; userId?: string; limit?: unknown; beforeSeq?: unknown }) {
    const where: any = {}
    if (q.type) where.eventType = String(q.type).slice(0, 64)
    if (q.userId) { if (!UUID_RE.test(q.userId)) throw new BadRequestException('userId must be a UUID'); where.userId = q.userId }
    const b = Number(q.beforeSeq); if (Number.isInteger(b) && b > 0) where.seq = { lt: BigInt(b) }
    const rows = await this.prisma.auditLog.findMany({ where, orderBy: { seq: 'desc' }, take: clampLimit(q.limit, 100) })
    return { events: rows.map((e: any) => ({ seq: e.seq === null ? null : Number(e.seq), id: e.id, eventType: e.eventType, userId: e.userId, mediaId: e.mediaId, reason: e.reason, ipAddress: e.ipAddress, timestamp: e.timestamp, eventHash: e.eventHash })) }
  }

  /** Database-level tamper evidence only (see AUDIT_INTEGRITY.md): a DB admin who rewrites the whole chain is only caught by externally stored checkpoints. */
  async verifyAudit(adminId: string, ip?: string) {
    const result = await new AuditIntegrity(this.exec).verifyChain()
    await this.audit(adminId, 'ADMIN_AUDIT_VERIFIED', result.ok ? `ok events=${result.events}` : `FAILED seq=${result.badSeq}`, ip)
    return { ...result, scope: 'database-level (not independently anchored)' }
  }

  /** Security-relevant subset of the audit log, newest first. */
  static readonly SECURITY_EVENTS = ['AUTH_LOGIN_FAILED', 'AUTH_MFA_FAILED', 'AUTH_REAUTH_FAILED', 'KEY_STEP_UP_FAILED', 'ACCOUNT_DEACTIVATED', 'PASSWORD_CHANGED', 'PASSWORD_RESET_REQUESTED', 'PASSWORD_RESET_COMPLETED',
    'MFA_ENABLED', 'MFA_DISABLED', 'MFA_RECOVERY_CODE_USED', 'MFA_RECOVERY_CODES_REGENERATED', 'SESSION_REVOKED', 'KEY_REVOKED', 'KEY_ROTATED', 'MEDIA_REVOKED', 'ADMIN_USER_DEACTIVATED', 'ADMIN_USER_ACTIVATED', 'ADMIN_SESSIONS_REVOKED', 'ADMIN_AUDIT_VERIFIED']
  async securityEvents(limit?: unknown) {
    const rows = await this.prisma.auditLog.findMany({ where: { eventType: { in: AdminService.SECURITY_EVENTS } }, orderBy: { seq: 'desc' }, take: clampLimit(limit, 100) })
    return { events: rows.map((e: any) => ({ seq: e.seq === null ? null : Number(e.seq), eventType: e.eventType, userId: e.userId, reason: e.reason, ipAddress: e.ipAddress, timestamp: e.timestamp })) }
  }

  /** Effective, NON-SECRET configuration (what the running instance enforces). Changing it means changing the environment and redeploying. */
  config() {
    const e = process.env, n = (v: string | undefined, d: number) => Number(v) || d
    return {
      transfer: { maxFileBytes: n(e.TRANSFER_MAX_FILE_BYTES, 5 * 1024 ** 3), userQuotaBytes: n(e.TRANSFER_USER_QUOTA_BYTES, 20 * 1024 ** 3), maxActiveUploadsPerUser: n(e.TRANSFER_MAX_ACTIVE_UPLOADS, 5), sessionTtlHours: n(e.TRANSFER_SESSION_TTL_HOURS, 24), storage: 'local-filesystem' },
      auth: { secureCookies: authConfig().secureCookies, idleMinutes: authConfig().idleMs / 60_000, absoluteHours: authConfig().absoluteMs / 3_600_000, maxFailedLogins: authConfig().maxFailedLogins, trustProxyHops: n(e.TRUST_PROXY_HOPS, 0), corsOrigins: authConfig().origins },
      services: { smtpConfigured: !!e.SMTP_URL, redisConfigured: !!e.REDIS_URL, mfaKeyConfigured: (e.MFA_ENCRYPTION_KEY || '').length >= 32 },
      mode: e.NODE_ENV || 'development',
      note: 'Read-only. These values come from environment variables; change them in the deployment configuration.',
    }
  }

  async health() {
    const t0 = Date.now()
    await this.exec('SELECT 1', [])
    return { database: { ok: true, latencyMs: Date.now() - t0 }, time: new Date().toISOString(), uptimeSeconds: Math.round(process.uptime()), memoryRssMiB: Math.round(process.memoryUsage().rss / 1048576) }
  }
}
