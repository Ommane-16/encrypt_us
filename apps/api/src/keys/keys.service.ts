import { Injectable, NotFoundException, ForbiddenException, ConflictException, UnauthorizedException, BadRequestException } from '@nestjs/common'
import { createHash } from 'crypto'
import { verifyPassword } from '../common/password.js'
import { PrismaService } from '../prisma.service.js'
import { KEY_ALGORITHM, assertUuid, canonicalB64, isUniqueViolation, validateP256PublicKey } from '../common/validation.js'
import { bundleFingerprint } from '../common/signature.js'

const publicView = (k: any) => ({
  id: k.id,
  userId: k.userId,
  version: k.version,
  algorithm: k.algorithm,
  publicKey: k.publicKey,
  signingPublicKey: k.signingPublicKey ?? null,
  keyFormat: k.keyFormat ?? 1,
  fingerprint: k.fingerprint,
  status: k.status,
  createdAt: k.createdAt,
})

@Injectable()
export class KeysService {
  constructor(private prisma: PrismaService) {}

  /** Format-2 bundle: ECDH key + a DIFFERENT ECDSA signing key. The fingerprint covers both and is computed server-side. */
  private parseBundle(body: any) {
    const ecdh = validateP256PublicKey(body.publicKey)
    const signing = validateP256PublicKey(body.signingPublicKey, 'signingPublicKey')
    if (ecdh.equals(signing)) throw new BadRequestException('The signing key must be different from the key-agreement key')
    return { fingerprint: bundleFingerprint(ecdh, signing), signingPublicKey: body.signingPublicKey as string }
  }

  private fingerprint(raw: Buffer) {
    return createHash('sha256').update(raw).digest('hex')
  }

  /** Step-up authentication for rotation/revocation: the caller must re-prove knowledge of the account password. */
  private async assertPassword(userId: string, password: unknown) {
    if (typeof password !== 'string' || password.length < 1 || password.length > 128) {
      throw new BadRequestException('currentPassword is required')
    }
    const user = await this.prisma.user.findUnique({ where: { id: userId }, select: { passwordHash: true } })
    if (!user || !(await verifyPassword(user.passwordHash, password)).ok) {
      await this.prisma.auditLog.create({ data: { eventType: 'KEY_STEP_UP_FAILED', userId } })
      throw new UnauthorizedException('Password confirmation failed')
    }
  }

  async listMine(userId: string) {
    const keys = await this.prisma.userPublicKey.findMany({ where: { userId }, orderBy: { version: 'desc' } })
    return keys.map((k: any) => ({ ...publicView(k), rotatedAt: k.rotatedAt, revokedAt: k.revokedAt }))
  }

  /** First-time (or post-revocation) registration. Never replaces an ACTIVE key. */
  async register(userId: string, body: any, ipAddress?: string) {
    if (!body || typeof body !== 'object') throw new BadRequestException('Body required')
    if (body.algorithm !== undefined && body.algorithm !== KEY_ALGORITHM) throw new BadRequestException('Unsupported key algorithm')
    for (const forbidden of ['privateKey', 'privateKeyJwk', 'd', 'jwk']) {
      if (forbidden in body) throw new BadRequestException('Private key material must never be sent to the server')
    }
    const { fingerprint, signingPublicKey } = this.parseBundle(body)

    try {
      return await this.prisma.$transaction(async (tx: any) => {
        const sameKey = await tx.userPublicKey.findUnique({ where: { userId_fingerprint: { userId, fingerprint } } })
        if (sameKey) {
          if (sameKey.status === 'ACTIVE') return { ...publicView(sameKey), created: false } // idempotent retry
          throw new ConflictException('This public key was previously retired; generate a new key pair')
        }
        const active = await tx.userPublicKey.findFirst({ where: { userId, status: 'ACTIVE' } })
        if (active) throw new ConflictException('An active key already exists; use the authenticated rotation endpoint')
        const last = await tx.userPublicKey.findFirst({ where: { userId }, orderBy: { version: 'desc' } })
        const key = await tx.userPublicKey.create({
          data: { userId, version: (last?.version ?? 0) + 1, algorithm: KEY_ALGORITHM, publicKey: body.publicKey, signingPublicKey, keyFormat: 2, fingerprint },
        })
        await tx.auditLog.create({
          data: { eventType: 'KEY_REGISTERED', userId, ipAddress, reason: `keyId=${key.id} v${key.version} fp=${fingerprint.slice(0, 16)}` },
        })
        return { ...publicView(key), created: true }
      })
    } catch (err) {
      if (isUniqueViolation(err)) throw new ConflictException('Concurrent key registration; retry')
      throw err
    }
  }

  async rotate(userId: string, body: any, ipAddress?: string) {
    if (!body || typeof body !== 'object') throw new BadRequestException('Body required')
    for (const forbidden of ['privateKey', 'privateKeyJwk', 'd', 'jwk']) {
      if (forbidden in body) throw new BadRequestException('Private key material must never be sent to the server')
    }
    await this.assertPassword(userId, body.currentPassword)
    const { fingerprint, signingPublicKey } = this.parseBundle(body)

    try {
      return await this.prisma.$transaction(async (tx: any) => {
        if (await tx.userPublicKey.findUnique({ where: { userId_fingerprint: { userId, fingerprint } } })) {
          throw new ConflictException('This public key was already used; generate a new key pair')
        }
        const active = await tx.userPublicKey.findFirst({ where: { userId, status: 'ACTIVE' } })
        if (!active) throw new ConflictException('No active key to rotate; register a key instead')
        const last = await tx.userPublicKey.findFirst({ where: { userId }, orderBy: { version: 'desc' } })
        // Old key stays valid for DECRYPTING media already wrapped to it (the user keeps the old private key).
        await tx.userPublicKey.update({ where: { id: active.id }, data: { status: 'ROTATED', rotatedAt: new Date() } })
        const key = await tx.userPublicKey.create({
          data: { userId, version: (last?.version ?? active.version) + 1, algorithm: KEY_ALGORITHM, publicKey: body.publicKey, signingPublicKey, keyFormat: 2, fingerprint },
        })
        await tx.auditLog.create({
          data: { eventType: 'KEY_ROTATED', userId, ipAddress, reason: `old=${active.id} new=${key.id} v${key.version}` },
        })
        return publicView(key)
      }).then(async (k: any) => { await this.notifyPeers(userId, 'rotated'); return k })
    } catch (err) {
      if (isUniqueViolation(err)) throw new ConflictException('Concurrent key rotation; retry')
      throw err
    }
  }

  /** Revocation = "this key may be compromised". All envelopes wrapped to it stop being served. */
  async revoke(userId: string, keyIdRaw: string, body: any, ipAddress?: string) {
    const keyId = assertUuid(keyIdRaw, 'keyId')
    await this.assertPassword(userId, body?.currentPassword)
    const reason = typeof body?.reason === 'string' ? body.reason.slice(0, 200) : undefined

    return this.prisma.$transaction(async (tx: any) => {
      const key = await tx.userPublicKey.findUnique({ where: { id: keyId } })
      if (!key || key.userId !== userId) throw new NotFoundException('Key not found') // never reveal other users' key ids
      if (key.status === 'REVOKED') return { ...publicView(key), revokedEnvelopes: 0 }
      await tx.userPublicKey.update({ where: { id: keyId }, data: { status: 'REVOKED', revokedAt: new Date(), revokedReason: reason } })
      const res = await tx.mediaKeyEnvelope.updateMany({
        where: { recipientKeyId: keyId, status: 'ACTIVE' },
        data: { status: 'REVOKED', revokedAt: new Date() },
      })
      await tx.auditLog.create({
        data: { eventType: 'KEY_REVOKED', userId, ipAddress, reason: `keyId=${keyId} envelopesRevoked=${res.count}${reason ? ` reason=${reason}` : ''}` },
      })
      return { ...publicView({ ...key, status: 'REVOKED' }), revokedEnvelopes: res.count }
    }).then(async (r: any) => { await this.notifyPeers(userId, 'revoked'); return r })
  }

  /** Tell everyone who shares a conversation with this user that their secure key changed (they must re-verify). */
  private async notifyPeers(userId: string, what: 'rotated' | 'revoked') {
    const [me, mine] = await Promise.all([
      this.prisma.user.findUnique({ where: { id: userId }, select: { name: true } }),
      this.prisma.conversationMember.findMany({ where: { userId }, select: { conversationId: true } }),
    ])
    if (!mine.length) return
    const peers = await this.prisma.conversationMember.findMany({
      where: { conversationId: { in: mine.map((m: any) => m.conversationId) }, userId: { not: userId } },
      select: { userId: true },
    })
    const ids = [...new Set<string>(peers.map((p: any) => p.userId))]
    if (!ids.length) return
    await this.prisma.notification.createMany({
      data: ids.map((id) => ({
        userId: id, type: 'KEY_CHANGED', title: 'Security key changed',
        message: `${me?.name ?? 'A contact'}'s secure key was ${what}. Verify their security number again before trusting new media.`,
        metadata: JSON.stringify({ peerId: userId }),
      })),
    })
  }

  private async sharesConversation(a: string, b: string) {
    if (a === b) return true
    const shared = await this.prisma.conversation.findFirst({
      where: { AND: [{ members: { some: { userId: a } } }, { members: { some: { userId: b } } }] },
      select: { id: true },
    })
    return !!shared
  }

  /** Public key lookup for encrypting TO a user. Restricted to people you share a conversation with. */
  async getActiveForUser(requesterId: string, targetUserIdRaw: string) {
    const targetUserId = assertUuid(targetUserIdRaw, 'userId')
    if (!(await this.sharesConversation(requesterId, targetUserId))) throw new NotFoundException('No active key for this user')
    const key = await this.prisma.userPublicKey.findFirst({ where: { userId: targetUserId, status: 'ACTIVE' } })
    if (!key) throw new NotFoundException('No active key for this user')
    return publicView(key)
  }

  async getForConversation(requesterId: string, conversationIdRaw: string) {
    const conversationId = assertUuid(conversationIdRaw, 'conversationId')
    const membership = await this.prisma.conversationMember.findUnique({
      where: { conversationId_userId: { conversationId, userId: requesterId } },
    })
    if (!membership) throw new ForbiddenException('Not a member of this conversation')
    const members = await this.prisma.conversationMember.findMany({
      where: { conversationId },
      include: { user: { select: { id: true, name: true, username: true } } },
    })
    const keys = await this.prisma.userPublicKey.findMany({
      where: { userId: { in: members.map((m: any) => m.userId) }, status: 'ACTIVE' },
    })
    const byUser = new Map<string, any>(keys.map((k: any) => [k.userId, k]))
    return {
      conversationId,
      keys: members.filter((m: any) => byUser.has(m.userId)).map((m: any) => ({ user: m.user, key: publicView(byUser.get(m.userId)) })),
      missing: members.filter((m: any) => !byUser.has(m.userId)).map((m: any) => m.user),
    }
  }

  // ── encrypted key backup (opaque blob produced in the browser; the passphrase and the keys never reach the server) ──
  private validateBackupBlob(blob: any) {
    const bad = () => new BadRequestException('Invalid key backup')
    if (!blob || typeof blob !== 'object' || blob.v !== 1 || !blob.kdf || typeof blob.kdf !== 'object') throw bad()
    for (const k of Object.keys(blob)) if (!['v', 'kdf', 'iv', 'ct'].includes(k)) throw bad() // no stray fields (e.g. a raw key)
    const { name, m, t, p, salt, ...rest } = blob.kdf
    if (Object.keys(rest).length || name !== 'argon2id' || !Number.isInteger(m) || m < 19456 || m > 262144 || !Number.isInteger(t) || t < 2 || t > 10 || !Number.isInteger(p) || p < 1 || p > 4) throw bad()
    canonicalB64(salt, 16, 'kdf.salt'); canonicalB64(blob.iv, 12, 'iv')
    if (typeof blob.ct !== 'string' || blob.ct.length < 64 || blob.ct.length > 90_000 || !/^[A-Za-z0-9+/]+={0,2}$/.test(blob.ct)) throw bad()
    return { v: 1, kdf: { name, m, t, p, salt }, iv: blob.iv, ct: blob.ct }
  }

  async putBackup(userId: string, body: any, ipAddress?: string) {
    const keyId = assertUuid(body?.keyId, 'keyId')
    const blob = this.validateBackupBlob(body?.blob)
    const key = await this.prisma.userPublicKey.findUnique({ where: { id: keyId } })
    if (!key || key.userId !== userId || key.status !== 'ACTIVE') throw new NotFoundException('Key not found')
    await this.prisma.keyBackup.upsert({ where: { userId }, update: { keyId, blob, updatedAt: new Date() }, create: { userId, keyId, blob } })
    await this.prisma.auditLog.create({ data: { eventType: 'KEY_BACKUP_UPLOADED', userId, ipAddress, reason: `keyId=${keyId}` } })
    return { stored: true, keyId }
  }

  async getBackup(userId: string, ipAddress?: string) {
    const row = await this.prisma.keyBackup.findUnique({ where: { userId } })
    if (!row) throw new NotFoundException('No key backup')
    await this.prisma.auditLog.create({ data: { eventType: 'KEY_BACKUP_FETCHED', userId, ipAddress } })
    return { keyId: row.keyId, blob: row.blob, updatedAt: row.updatedAt }
  }
}
