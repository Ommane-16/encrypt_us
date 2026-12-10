import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common'
import { PrismaService } from '../prisma.service.js'
import { UUID_RE, isUniqueViolation } from '../common/validation.js'
import { CLASSIFICATIONS, isClassification } from './classification.js'

export type OrgRole = 'OWNER' | 'ADMIN' | 'MANAGER' | 'MEMBER' | 'EXTERNAL'
export const ROLES: OrgRole[] = ['OWNER', 'ADMIN', 'MANAGER', 'MEMBER', 'EXTERNAL']
const RANK: Record<OrgRole, number> = { OWNER: 5, ADMIN: 4, MANAGER: 3, MEMBER: 2, EXTERNAL: 1 }
/** Highest role each role may grant by invitation or role change (OWNER only via an explicit transfer by an owner). */
const MAY_GRANT: Record<OrgRole, OrgRole[]> = { OWNER: ['OWNER', 'ADMIN', 'MANAGER', 'MEMBER', 'EXTERNAL'], ADMIN: ['MANAGER', 'MEMBER', 'EXTERNAL'], MANAGER: ['MEMBER', 'EXTERNAL'], MEMBER: [], EXTERNAL: [] }
const SLUG = /^[a-z0-9](?:[a-z0-9-]{1,38})[a-z0-9]$/
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,255}$/
const INVITE_TTL_MS = 7 * 86400_000

/**
 * Tenant isolation rule: EVERY organization route first resolves the caller's membership in THAT organization
 * (`member()`); a non-member gets 404 (same answer as "does not exist"), so ids cannot be probed. Resources are always
 * looked up by (id AND organizationId), never by id alone.
 */
@Injectable()
export class OrganizationsService {
  constructor(private prisma: PrismaService) {}

  private async audit(tx: any, type: string, userId: string, orgId: string, detail: string, ip?: string) {
    // The org id is the first token of `reason`, which is covered by the audit hash chain.
    return tx.auditLog.create({ data: { eventType: type, userId, reason: `org=${orgId} ${detail}`, ipAddress: ip } })
  }
  private id(v: string) { if (!UUID_RE.test(v)) throw new NotFoundException('Not found'); return v }

  /** Caller's membership, or 404. `min` = lowest acceptable role, else 403. */
  async member(orgId: string, userId: string, min?: OrgRole) {
    this.id(orgId)
    const m = await this.prisma.organizationMember.findUnique({ where: { userId_organizationId: { userId, organizationId: orgId } } })
    if (!m) throw new NotFoundException('Organization not found')
    if (min && RANK[m.role as OrgRole] < RANK[min]) throw new ForbiddenException('Insufficient organization role')
    return m as typeof m & { role: OrgRole }
  }

  async create(userId: string, b: any, ip?: string) {
    const name = typeof b?.name === 'string' ? b.name.trim() : ''
    if (name.length < 2 || name.length > 80) throw new BadRequestException('name must be 2-80 characters')
    let slug = typeof b?.slug === 'string' && b.slug ? b.slug.toLowerCase() : name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40)
    if (!SLUG.test(slug)) throw new BadRequestException('slug must be 3-40 lowercase letters, digits or hyphens')
    const description = typeof b?.description === 'string' ? b.description.slice(0, 500) : null
    try {
      return await this.prisma.$transaction(async (tx: any) => {
        const org = await tx.organization.create({ data: { name, slug, description, createdById: userId, members: { create: { userId, role: 'OWNER' } } } })
        await this.audit(tx, 'ORG_CREATED', userId, org.id, `slug=${slug}`, ip)
        return this.view(org, 'OWNER')
      })
    } catch (e) { if (isUniqueViolation(e)) throw new ConflictException('That slug is already taken'); throw e }
  }

  private view(o: any, role: OrgRole) {
    return { id: o.id, name: o.name, slug: o.slug, description: o.description, role, createdAt: o.createdAt,
      settings: { defaultClassification: o.defaultClassification, allowExternalSharing: o.allowExternalSharing, maxLinkExpiryHours: o.maxLinkExpiryHours, requirePassphraseForLinks: o.requirePassphraseForLinks } }
  }

  async mine(userId: string) {
    const ms = await this.prisma.organizationMember.findMany({ where: { userId }, include: { organization: true }, orderBy: { joinedAt: 'asc' } })
    return ms.map((m: any) => this.view(m.organization, m.role))
  }

  async get(orgId: string, userId: string) {
    const m = await this.member(orgId, userId)
    const o = await this.prisma.organization.findUnique({ where: { id: orgId } })
    return { ...this.view(o, m.role), memberCount: await this.prisma.organizationMember.count({ where: { organizationId: orgId } }) }
  }

  async update(orgId: string, userId: string, b: any, ip?: string) {
    await this.member(orgId, userId, 'ADMIN')
    const data: any = {}
    if (b?.name !== undefined) { if (typeof b.name !== 'string' || b.name.trim().length < 2 || b.name.length > 80) throw new BadRequestException('name must be 2-80 characters'); data.name = b.name.trim() }
    if (b?.description !== undefined) { if (b.description !== null && (typeof b.description !== 'string' || b.description.length > 500)) throw new BadRequestException('description too long'); data.description = b.description }
    const s = b?.settings ?? {}
    if (s.defaultClassification !== undefined) { if (!isClassification(s.defaultClassification)) throw new BadRequestException(`defaultClassification must be one of ${CLASSIFICATIONS.join(', ')}`); data.defaultClassification = s.defaultClassification }
    if (s.allowExternalSharing !== undefined) { if (typeof s.allowExternalSharing !== 'boolean') throw new BadRequestException('allowExternalSharing must be a boolean'); data.allowExternalSharing = s.allowExternalSharing }
    if (s.requirePassphraseForLinks !== undefined) { if (typeof s.requirePassphraseForLinks !== 'boolean') throw new BadRequestException('requirePassphraseForLinks must be a boolean'); data.requirePassphraseForLinks = s.requirePassphraseForLinks }
    if (s.maxLinkExpiryHours !== undefined) { const v = s.maxLinkExpiryHours; if (v !== null && (!Number.isInteger(v) || v < 1 || v > 8760)) throw new BadRequestException('maxLinkExpiryHours must be 1-8760 or null'); data.maxLinkExpiryHours = v }
    if (!Object.keys(data).length) throw new BadRequestException('Nothing to update')
    return this.prisma.$transaction(async (tx: any) => {
      const o = await tx.organization.update({ where: { id: orgId }, data })
      await this.audit(tx, 'ORG_SETTINGS_CHANGED', userId, orgId, `fields=${Object.keys(data).sort().join(',')}`, ip)
      return this.view(o, (await this.member(orgId, userId)).role)
    })
  }

  // ── members ───────────────────────────────────────────────────────────────
  async members(orgId: string, userId: string) {
    const me = await this.member(orgId, userId)
    if (me.role === 'EXTERNAL') throw new ForbiddenException('External collaborators cannot list organization members')
    const ms = await this.prisma.organizationMember.findMany({ where: { organizationId: orgId }, include: { user: { select: { id: true, name: true, username: true, email: true, isVerified: true } } }, orderBy: { joinedAt: 'asc' } })
    return ms.map((m: any) => ({ userId: m.userId, role: m.role, joinedAt: m.joinedAt, name: m.user.name, username: m.user.username, email: m.user.email, isVerified: m.user.isVerified }))
  }

  async setRole(orgId: string, actorId: string, targetId: string, role: unknown, ip?: string) {
    const me = await this.member(orgId, actorId, 'MANAGER'); this.id(targetId)
    if (typeof role !== 'string' || !ROLES.includes(role as OrgRole)) throw new BadRequestException(`role must be one of ${ROLES.join(', ')}`)
    return this.prisma.$transaction(async (tx: any) => {
      const t = await tx.organizationMember.findUnique({ where: { userId_organizationId: { userId: targetId, organizationId: orgId } } })
      if (!t) throw new NotFoundException('Member not found')
      if (targetId === actorId && role !== t.role && me.role !== 'OWNER') throw new ForbiddenException('You cannot change your own role')
      // Must be allowed to grant the new role AND to modify someone currently holding the old one.
      if (!MAY_GRANT[me.role].includes(role as OrgRole) || RANK[t.role as OrgRole] >= RANK[me.role] && me.role !== 'OWNER') throw new ForbiddenException('You cannot assign that role')
      if (t.role === 'OWNER' && role !== 'OWNER') {
        const owners = await tx.organizationMember.count({ where: { organizationId: orgId, role: 'OWNER' } })
        if (owners <= 1) throw new ConflictException('An organization must keep at least one owner')
      }
      await tx.organizationMember.update({ where: { id: t.id }, data: { role } })
      await this.audit(tx, 'ORG_ROLE_CHANGED', actorId, orgId, `target=${targetId} ${t.role}->${role}`, ip)
      return { userId: targetId, role }
    })
  }

  async removeMember(orgId: string, actorId: string, targetId: string, ip?: string) {
    const me = await this.member(orgId, actorId); this.id(targetId)
    const self = targetId === actorId
    if (!self && RANK[me.role] < RANK.MANAGER) throw new ForbiddenException('Insufficient organization role')
    return this.prisma.$transaction(async (tx: any) => {
      const t = await tx.organizationMember.findUnique({ where: { userId_organizationId: { userId: targetId, organizationId: orgId } } })
      if (!t) throw new NotFoundException('Member not found')
      if (!self && (RANK[t.role as OrgRole] >= RANK[me.role] && me.role !== 'OWNER')) throw new ForbiddenException('You cannot remove a member of equal or higher role')
      if (t.role === 'OWNER' && (await tx.organizationMember.count({ where: { organizationId: orgId, role: 'OWNER' } })) <= 1) throw new ConflictException('An organization must keep at least one owner')
      await tx.organizationMember.delete({ where: { id: t.id } })
      // Access ends with membership: leave org conversations and lose wrapped-key access to media shared in them.
      const convs = (await tx.conversation.findMany({ where: { organizationId: orgId }, select: { id: true } })).map((c: any) => c.id)
      await tx.conversationMember.deleteMany({ where: { userId: targetId, conversationId: { in: convs } } })
      const media = (await tx.message.findMany({ where: { conversationId: { in: convs }, mediaId: { not: null } }, select: { mediaId: true } })).map((m: any) => m.mediaId)
      await tx.mediaRecipient.updateMany({ where: { recipientId: targetId, mediaId: { in: media } }, data: { isRevoked: true } })
      await tx.mediaKeyEnvelope.updateMany({ where: { recipientId: targetId, mediaId: { in: media }, status: 'ACTIVE' }, data: { status: 'REVOKED', revokedAt: new Date() } })
      await this.audit(tx, 'ORG_MEMBER_REMOVED', actorId, orgId, `target=${targetId} role=${t.role}${self ? ' (left)' : ''} revokedMedia=${media.length}`, ip)
      return { removed: true }
    })
  }

  // ── invitations ───────────────────────────────────────────────────────────
  async invite(orgId: string, actorId: string, b: any, ip?: string) {
    const me = await this.member(orgId, actorId, 'MANAGER')
    const email = typeof b?.email === 'string' ? b.email.trim().toLowerCase() : ''
    if (!EMAIL.test(email)) throw new BadRequestException('A valid email is required')
    const role = b?.role ?? 'MEMBER'
    if (!ROLES.includes(role) || role === 'OWNER' || !MAY_GRANT[me.role].includes(role)) throw new ForbiddenException('You cannot invite with that role')
    const org = await this.prisma.organization.findUnique({ where: { id: orgId } })
    if (role === 'EXTERNAL' && !org!.allowExternalSharing) throw new ConflictException('This organization does not allow external collaborators')
    const existing = await this.prisma.user.findFirst({ where: { email: { equals: email, mode: 'insensitive' } }, select: { id: true } })
    if (existing && (await this.prisma.organizationMember.findUnique({ where: { userId_organizationId: { userId: existing.id, organizationId: orgId } } }))) throw new ConflictException('That person is already a member')
    try {
      return await this.prisma.$transaction(async (tx: any) => {
        // An expired invitation must not block a fresh one (the unique index covers every PENDING row).
        await tx.organizationInvitation.updateMany({ where: { organizationId: orgId, email, status: 'PENDING', expiresAt: { lte: new Date() } }, data: { status: 'REVOKED', respondedAt: new Date() } })
        const inv = await tx.organizationInvitation.create({ data: { organizationId: orgId, email, role, invitedById: actorId, expiresAt: new Date(Date.now() + INVITE_TTL_MS) } })
        await this.audit(tx, 'ORG_INVITATION_SENT', actorId, orgId, `invitation=${inv.id} role=${role}`, ip)
        return this.invView(inv)
      })
    } catch (e) { if (isUniqueViolation(e)) throw new ConflictException('A pending invitation already exists for that email'); throw e }
  }
  private invView(i: any, org?: any) { return { id: i.id, organizationId: i.organizationId, ...(org ? { organizationName: org.name } : {}), email: i.email, role: i.role, status: i.status, expiresAt: i.expiresAt, createdAt: i.createdAt } }

  async listInvitations(orgId: string, userId: string) {
    await this.member(orgId, userId, 'MANAGER')
    return (await this.prisma.organizationInvitation.findMany({ where: { organizationId: orgId }, orderBy: { createdAt: 'desc' }, take: 200 })).map((i: any) => this.invView(i))
  }

  async revokeInvitation(orgId: string, userId: string, invId: string, ip?: string) {
    await this.member(orgId, userId, 'MANAGER'); this.id(invId)
    return this.prisma.$transaction(async (tx: any) => {
      const r = await tx.organizationInvitation.updateMany({ where: { id: invId, organizationId: orgId, status: 'PENDING' }, data: { status: 'REVOKED', respondedAt: new Date() } })
      if (r.count !== 1) throw new NotFoundException('Pending invitation not found')
      await this.audit(tx, 'ORG_INVITATION_REVOKED', userId, orgId, `invitation=${invId}`, ip)
      return { revoked: true }
    })
  }

  /** Invitations addressed to the caller's own, VERIFIED email address. */
  async myInvitations(userId: string) {
    const u = await this.prisma.user.findUnique({ where: { id: userId } })
    if (!u || !u.isVerified) return []
    const rows = await this.prisma.organizationInvitation.findMany({ where: { email: u.email.toLowerCase(), status: 'PENDING', expiresAt: { gt: new Date() } }, include: { organization: { select: { name: true } } } })
    return rows.map((i: any) => this.invView(i, i.organization))
  }

  async respond(userId: string, invId: string, accept: boolean, ip?: string) {
    this.id(invId)
    const u = await this.prisma.user.findUnique({ where: { id: userId } })
    if (!u) throw new NotFoundException('Invitation not found')
    // Without a verified email anyone could register with a victim's address and accept their invitation.
    if (!u.isVerified) throw new ForbiddenException({ code: 'EMAIL_NOT_VERIFIED', message: 'Verify your email address before responding to invitations' })
    return this.prisma.$transaction(async (tx: any) => {
      const inv = await tx.organizationInvitation.findUnique({ where: { id: invId } })
      if (!inv || inv.email !== u.email.toLowerCase()) throw new NotFoundException('Invitation not found') // not yours == not found
      const claimed = await tx.organizationInvitation.updateMany({ where: { id: invId, status: 'PENDING', expiresAt: { gt: new Date() } }, data: { status: accept ? 'ACCEPTED' : 'REJECTED', respondedAt: new Date() } })
      if (claimed.count !== 1) throw new ConflictException('This invitation is no longer pending')
      if (accept) {
        await tx.organizationMember.create({ data: { userId, organizationId: inv.organizationId, role: inv.role } })
      }
      await this.audit(tx, accept ? 'ORG_INVITATION_ACCEPTED' : 'ORG_INVITATION_REJECTED', userId, inv.organizationId, `invitation=${invId}${accept ? ` role=${inv.role}` : ''}`, ip)
      return { status: accept ? 'ACCEPTED' : 'REJECTED', organizationId: inv.organizationId }
    })
  }

  // ── organization conversations ────────────────────────────────────────────
  async createConversation(orgId: string, actorId: string, b: any, ip?: string) {
    const me = await this.member(orgId, actorId, 'MEMBER') // externals cannot start conversations
    const name = typeof b?.name === 'string' ? b.name.trim() : ''
    if (name.length < 1 || name.length > 80) throw new BadRequestException('name must be 1-80 characters')
    const ids: string[] = Array.isArray(b?.memberIds) ? [...new Set<string>(b.memberIds.filter((x: unknown) => typeof x === 'string'))].filter((x) => x !== actorId) : []
    if (ids.length > 200 || ids.some((x) => !UUID_RE.test(x))) throw new BadRequestException('memberIds must be up to 200 UUIDs')
    const ms = await this.prisma.organizationMember.findMany({ where: { organizationId: orgId, userId: { in: ids } } })
    if (ms.length !== ids.length) throw new BadRequestException('Every member must belong to this organization') // identical for "unknown" and "other tenant"
    const org = await this.prisma.organization.findUnique({ where: { id: orgId } })
    if (ms.some((m: any) => m.role === 'EXTERNAL') && !org!.allowExternalSharing) throw new ConflictException('This organization does not allow external collaborators')
    void me
    return this.prisma.$transaction(async (tx: any) => {
      const c = await tx.conversation.create({ data: { type: 'ORGANIZATION', name, organizationId: orgId, members: { create: [{ userId: actorId, role: 'ADMIN' }, ...ids.map((userId) => ({ userId, role: 'MEMBER' }))] } }, include: { members: true } })
      await this.audit(tx, 'ORG_CONVERSATION_CREATED', actorId, orgId, `conversation=${c.id} members=${ids.length + 1}`, ip)
      return c
    })
  }

  async addConversationMember(orgId: string, actorId: string, convId: string, userId: unknown, ip?: string) {
    const me = await this.member(orgId, actorId, 'MEMBER'); this.id(convId)
    if (typeof userId !== 'string' || !UUID_RE.test(userId)) throw new BadRequestException('userId must be a UUID')
    const conv = await this.prisma.conversation.findFirst({ where: { id: convId, organizationId: orgId }, include: { members: { where: { userId: actorId } } } })
    if (!conv) throw new NotFoundException('Conversation not found')
    const isConvAdmin = conv.members[0]?.role === 'ADMIN'
    if (!isConvAdmin && RANK[me.role] < RANK.ADMIN) throw new NotFoundException('Conversation not found') // not a participant: invisible
    const target = await this.prisma.organizationMember.findUnique({ where: { userId_organizationId: { userId, organizationId: orgId } } })
    if (!target) throw new BadRequestException('Every member must belong to this organization')
    const org = await this.prisma.organization.findUnique({ where: { id: orgId } })
    if (target.role === 'EXTERNAL' && !org!.allowExternalSharing) throw new ConflictException('This organization does not allow external collaborators')
    return this.prisma.$transaction(async (tx: any) => {
      try { await tx.conversationMember.create({ data: { conversationId: convId, userId, role: 'MEMBER' } }) } catch (e) { if (isUniqueViolation(e)) throw new ConflictException('Already a member'); throw e }
      await this.audit(tx, 'ORG_CONVERSATION_MEMBER_ADDED', actorId, orgId, `conversation=${convId} target=${userId}`, ip)
      return { added: true }
    })
  }

  async conversations(orgId: string, userId: string) {
    await this.member(orgId, userId)
    const cs = await this.prisma.conversation.findMany({ where: { organizationId: orgId, members: { some: { userId } } }, include: { _count: { select: { members: true } } }, orderBy: { updatedAt: 'desc' } })
    return cs.map((c: any) => ({ id: c.id, name: c.name, memberCount: c._count.members, updatedAt: c.updatedAt }))
  }

  async activity(orgId: string, userId: string, limit = 100) {
    await this.member(orgId, userId, 'MANAGER')
    const rows = await this.prisma.auditLog.findMany({ where: { reason: { startsWith: `org=${orgId} ` } }, orderBy: { seq: 'desc' }, take: Math.min(Math.max(limit, 1), 200) })
    return rows.map((e: any) => ({ seq: e.seq === null ? null : Number(e.seq), eventType: e.eventType, actorId: e.userId, detail: String(e.reason).slice(orgId.length + 5), timestamp: e.timestamp }))
  }

  /** For media policy enforcement: the org context of a conversation (null for non-organization conversations). */
  async contextForConversation(conversationId: string, senderId: string) {
    const c = await this.prisma.conversation.findUnique({ where: { id: conversationId }, select: { organizationId: true } })
    if (!c?.organizationId) return null
    const org = await this.prisma.organization.findUnique({ where: { id: c.organizationId } })
    const me = await this.prisma.organizationMember.findUnique({ where: { userId_organizationId: { userId: senderId, organizationId: c.organizationId } } })
    if (!org || !me) throw new ForbiddenException('You are not a member of this organization')
    return { org, role: me.role as OrgRole }
  }

  /** Org context of a media item (via the conversation it was sent in), for the owner; null if it is not organization media. */
  async contextForMedia(mediaId: string, userId: string) {
    const msg = await this.prisma.message.findFirst({ where: { mediaId }, select: { conversation: { select: { organizationId: true } } } })
    const orgId = msg?.conversation?.organizationId
    if (!orgId) return null
    const org = await this.prisma.organization.findUnique({ where: { id: orgId } })
    const me = await this.prisma.organizationMember.findUnique({ where: { userId_organizationId: { userId, organizationId: orgId } } })
    if (!org || !me) throw new ForbiddenException('You are no longer a member of the organization that owns this item')
    return { org, role: me.role as OrgRole }
  }
  async roles(orgId: string, userIds: string[]) {
    const ms = await this.prisma.organizationMember.findMany({ where: { organizationId: orgId, userId: { in: userIds } } })
    return new Map<string, OrgRole>(ms.map((m: any) => [m.userId, m.role]))
  }
}
