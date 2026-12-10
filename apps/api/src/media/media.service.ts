import { Injectable, NotFoundException, ForbiddenException, BadRequestException } from '@nestjs/common'
import { canonicalB64 } from '../common/validation.js'
import { LinkRepository } from './link.repository.js'
import { hashSecret, verifySecret } from '../common/passphrase.js'
import { PrismaService } from '../prisma.service.js'
import { TransferService } from '../transfer/transfer.service.js'
import { OrganizationsService } from '../organizations/organizations.service.js'
import { checkLink, isClassification } from '../organizations/classification.js'
import * as crypto from 'crypto'

const b64u = (b: Buffer) => b.toString('base64url')

@Injectable()
export class MediaService {
  private links = new LinkRepository((sql, params) => (this.prisma as any).$queryRawUnsafe(sql, ...params))

  constructor(private prisma: PrismaService, private transfer: TransferService, private orgs: OrganizationsService) {}

  async addRecipient(mediaId: string, ownerId: string, recipientId: string) {
    const media = await this.prisma.media.findUnique({ where: { id: mediaId } })
    if (!media) throw new NotFoundException('Media not found')
    if (media.ownerId !== ownerId) throw new ForbiddenException('Not the owner')

    return this.prisma.mediaRecipient.upsert({
      where: { mediaId_recipientId: { mediaId, recipientId } },
      update: { isRevoked: false },
      create: { mediaId, recipientId },
    })
  }

  async getById(mediaId: string, requesterId: string) {
    const media = await this.prisma.media.findUnique({
      where: { id: mediaId },
      include: {
        policies: true,
        recipients: { where: { recipientId: requesterId } },
      },
    })
    if (!media) throw new NotFoundException('Media not found')

    // Must be owner or recipient
    const isOwner = media.ownerId === requesterId
    const myRecipient = media.recipients[0] || null
    if (!isOwner && !myRecipient) throw new ForbiddenException('Not authorized')

    const policy = media.policies[0] || null

    return {
      id: media.id,
      filename: media.filename,
      mimeType: media.mimeType,
      fileSize: media.fileSize,
      encryptionAlgorithm: media.encryptionAlgorithm,
      encryptionVersion: (media as any).encryptionVersion ?? 0,
      policy,
      myRecipient: myRecipient ? {
        viewCount: myRecipient.viewCount,
        isRevoked: myRecipient.isRevoked,
        firstAccessAt: myRecipient.firstAccessAt,
      } : null,
    }
  }

  async revoke(mediaId: string, requesterId: string, targetUserId?: string) {
    const media = await this.prisma.media.findUnique({ where: { id: mediaId } })
    if (!media) throw new NotFoundException('Media not found')
    if (media.ownerId !== requesterId) throw new ForbiddenException('Only the owner can revoke access')

    if (targetUserId) {
      // Revoke specific recipient
      await this.prisma.mediaRecipient.updateMany({
        where: { mediaId, recipientId: targetUserId },
        data: { isRevoked: true },
      })
    } else {
      // Global revocation
      await this.prisma.mediaRecipient.updateMany({
        where: { mediaId },
        data: { isRevoked: true },
      })
    }

    // Recipient-side encrypted media: stop serving the wrapped key(s). (A recipient who already unwrapped the key keeps
    // it in memory/offline copies - cryptographic revocation is impossible; this stops all FUTURE server-mediated access.)
    await this.prisma.mediaKeyEnvelope.updateMany({
      where: { mediaId, status: 'ACTIVE', ...(targetUserId ? { recipientId: targetUserId } : { recipientId: { not: requesterId } }) },
      data: { status: 'REVOKED', revokedAt: new Date() },
    })

    await this.prisma.revocation.create({
      data: {
        mediaId,
        targetType: targetUserId ? 'USER' : 'GLOBAL',
        targetId: targetUserId,
      },
    })

    await this.prisma.auditLog.create({
      data: {
        eventType: 'MEDIA_REVOKED',
        userId: requesterId,
        mediaId,
        reason: targetUserId ? `Revoked for user ${targetUserId}` : 'Global revocation',
      },
    })

    return { revoked: true }
  }

  async getAuditLog(mediaId: string, requesterId: string) {
    const media = await this.prisma.media.findUnique({ where: { id: mediaId } })
    if (!media) throw new NotFoundException('Media not found')
    if (media.ownerId !== requesterId) throw new ForbiddenException('Only the owner can view audit logs')

    return this.prisma.auditLog.findMany({
      where: { mediaId },
      orderBy: { timestamp: 'desc' },
      include: { user: { select: { id: true, name: true, username: true } } },
    })
  }

  async createAccessLink(
    mediaId: string,
    ownerId: string,
    expirationMinutes?: number,
    maxViews?: number,
    passphrase?: string,
    linkEnvelope?: { iv: string; wrapped: string },
  ) {
    if (expirationMinutes !== undefined) {
      if (typeof expirationMinutes !== 'number' || expirationMinutes < 1 || expirationMinutes > 10080) {
        throw new BadRequestException('Expiration must be between 1 and 10080 minutes (7 days)')
      }
    }

    if (maxViews !== undefined && maxViews !== null) {
      if (typeof maxViews !== 'number' || maxViews < 1 || maxViews > 1000) {
        throw new BadRequestException('Max views must be between 1 and 1000')
      }
    }

    if (passphrase !== undefined && passphrase !== null && passphrase !== '') {
      if (typeof passphrase !== 'string' || passphrase.length < 8 || passphrase.length > 128) {
        throw new BadRequestException('Passphrase must be between 8 and 128 characters')
      }
    }

    const media = await this.prisma.media.findUnique({ where: { id: mediaId } })
    if (!media) throw new NotFoundException('Media not found')
    if (media.ownerId !== ownerId) throw new ForbiddenException('Not authorized to generate link')
    // Organization media: classification and organization settings decide whether and how it may be shared by link.
    const octx = await this.orgs.contextForMedia(mediaId, ownerId)
    if (octx) {
      const cls = isClassification((media as any).classification) ? (media as any).classification : octx.org.defaultClassification
      const problems = checkLink(cls, octx.org as any, { expirationMinutes, maxViews, hasPassphrase: !!passphrase })
      if (problems.length) throw new ForbiddenException({ code: 'POLICY_VIOLATION', message: problems.join('; ') })
    }

    // Recipient-side encrypted media: the file key is wrapped under a random link secret that exists ONLY in the URL
    // fragment (never sent here). Without a link envelope no usable link can be created.
    let validatedLinkEnvelope: { iv: string; wrapped: string } | null = null
    if ((media as any).encryptionVersion === 1) {
      if (!linkEnvelope) throw new BadRequestException('linkEnvelope is required for end-to-end encrypted media')
      canonicalB64(linkEnvelope.iv, 12, 'linkEnvelope.iv')
      canonicalB64(linkEnvelope.wrapped, 48, 'linkEnvelope.wrapped')
      validatedLinkEnvelope = { iv: linkEnvelope.iv, wrapped: linkEnvelope.wrapped }
    }

    const expiresAt = new Date(Date.now() + (expirationMinutes || 60) * 60 * 1000)
    const opaqueToken = crypto.randomBytes(32).toString('hex')
    const passphraseHash = passphrase ? await hashSecret(passphrase) : null // Argon2id, unique salt

    const created = await this.links.create({
      senderId: ownerId,
      mediaId,
      token: opaqueToken,
      expiresAt,
      maxViews: maxViews || null,
      passphraseHash,
      linkEnvelope: validatedLinkEnvelope,
    })

    return {
      linkId: created.token,
      expiresAt: created.expiresAt,
      hasPassphrase: !!passphrase,
    }
  }

  /** Owner revokes a link. Returns generic NotFound for non-owners / unknown / already-final links. */
  async revokeLink(token: string, ownerId: string) {
    if (typeof token !== 'string' || !/^[0-9a-f]{64}$/.test(token)) throw new NotFoundException('Link not found')
    if (!(await this.links.revoke(token, ownerId))) throw new NotFoundException('Link not found')
    return { revoked: true }
  }

  // ── secure-link download tokens ─────────────────────────────────────────────────────────────────────────
  // A link access consumes ONE view (atomically) and yields a short-lived, HMAC-signed download token bound to that link and media.
  // The token only authorises ranged reads of the ciphertext (the file key still needs the secret in the URL fragment). Every ranged
  // request re-checks that the link was not revoked and the media was not deleted. The token lifetime is the view-duration limit.
  private dlKey() { return crypto.createHmac('sha256', process.env.JWT_SECRET || 'development-secret-key-do-not-use-in-production').update('encryptus-link-download-v1').digest() }
  private signDl(linkId: string, mediaId: string, exp: number) {
    const body = b64u(Buffer.from(`${linkId}.${mediaId}.${exp}`))
    return `${body}.${b64u(crypto.createHmac('sha256', this.dlKey()).update(body).digest())}`
  }
  private verifyDl(token: string): { linkId: string; mediaId: string } | null {
    if (typeof token !== 'string' || token.length > 400) return null
    const [body, sig] = token.split('.')
    if (!body || !sig) return null
    const want = crypto.createHmac('sha256', this.dlKey()).update(body).digest()
    let got: Buffer; try { got = Buffer.from(sig, 'base64url') } catch { return null }
    if (got.length !== want.length || !crypto.timingSafeEqual(got, want)) return null
    const [linkId, mediaId, exp] = Buffer.from(body, 'base64url').toString().split('.')
    if (!linkId || !mediaId || !(Number(exp) > Date.now())) return null
    return { linkId, mediaId }
  }

  async getAccessByLink(token: string, passphrase?: string, ipAddress?: string) {
    // One generic external error for every denial (unknown, revoked, expired, exhausted, wrong passphrase) so the
    // response does not reveal which condition applied. Only "passphrase required" is distinguishable (UX needs it).
    const denied = () => new ForbiddenException('ACCESS_DENIED')
    if (typeof token !== 'string' || !/^[0-9a-f]{64}$/.test(token)) throw denied()

    const link = await this.links.findByToken(token)
    if (!link || link.status !== 'PENDING' || link.expired || !link.mediaId) throw denied()

    if (link.passphraseHash) {
      if (!passphrase) throw new ForbiddenException('PASSPHRASE_REQUIRED')
      if (typeof passphrase !== 'string' || passphrase.length > 128 || !(await verifySecret(link.passphraseHash, passphrase))) {
        // Persisted immediately: there is no surrounding transaction that can roll this back.
        await this.links.recordFailedAttempt(link.id, ipAddress)
        throw denied()
      }
    }

    const media = await this.prisma.media.findUnique({ where: { id: link.mediaId }, include: { policies: true } })
    // Only recipient-side-encrypted media can be shared by link (the server never holds file keys). Checked BEFORE consuming a view.
    if (!media || media.encryptionVersion !== 1 || media.storagePath === 'deleted' || !link.linkEnvelope) throw denied()
    if ((await this.transfer.blobs.size(media.storagePath)) !== Number(media.ciphertextSize)) throw denied()

    // The only place a view is consumed: one atomic conditional UPDATE (+ audit row in the same statement).
    const consumed = await this.links.consumeView(link.id, ipAddress)
    if (!consumed) throw denied()

    const policy = media.policies[0] || null
    const windowSecs = (policy?.maxViewingDurationSecs ?? 3600) + 120
    const exp = Date.now() + windowSecs * 1000
    // No plaintext file key is ever returned: the client combines linkEnvelope with the secret in the URL fragment.
    // The ciphertext is NOT in this response; it is streamed in ranges with the download token.
    return {
      media: {
        id: media.id, filename: media.filename, mimeType: media.mimeType, fileSize: Number(media.fileSize),
        ciphertextSize: Number(media.ciphertextSize), encryptionAlgorithm: media.encryptionAlgorithm, encryptionVersion: 1,
        partsRoot: media.ciphertextHash, owner: link.sender,
      },
      linkEnvelope: link.linkEnvelope,
      policy,
      download: { token: this.signDl(link.id, media.id, exp), expiresAt: new Date(exp).toISOString() },
    }
  }

  /** Range-capable ciphertext for a link download token. Revocation of the link or deletion of the media stops delivery immediately. */
  async openLinkCiphertext(linkToken: string, dlToken: string) {
    const denied = () => new ForbiddenException('ACCESS_DENIED')
    if (typeof linkToken !== 'string' || !/^[0-9a-f]{64}$/.test(linkToken)) throw denied()
    const t = this.verifyDl(dlToken)
    if (!t) throw denied()
    const link = await this.links.findByToken(linkToken)
    if (!link || link.id !== t.linkId || link.mediaId !== t.mediaId || link.status === 'REVOKED') throw denied()
    const media = await this.prisma.media.findUnique({ where: { id: t.mediaId } })
    if (!media || media.encryptionVersion !== 1 || media.storagePath === 'deleted') throw denied()
    const size = Number(media.ciphertextSize)
    if ((await this.transfer.blobs.size(media.storagePath)) !== size) throw denied()
    return { size, etag: media.ciphertextHash, open: (start: number, end: number) => this.transfer.blobs.openRange(media.storagePath, start, end) }
  }

  /**
   * Owner-initiated deletion: all access is revoked, secure links are killed, wrapped keys are revoked, the ciphertext object
   * is removed. The Media row remains as a tombstone (audit rows reference it). Idempotent.
   */
  async deleteMedia(mediaId: string, ownerId: string) {
    const media = await this.prisma.media.findUnique({ where: { id: mediaId } })
    if (!media) throw new NotFoundException('Media not found')
    if (media.ownerId !== ownerId) throw new ForbiddenException('Only the owner can delete this media')
    if (media.storagePath === 'deleted') return { deleted: true }
    const key = media.storagePath
    await this.prisma.$transaction(async (tx) => {
      await tx.mediaRecipient.updateMany({ where: { mediaId }, data: { isRevoked: true } })
      await tx.mediaKeyEnvelope.updateMany({ where: { mediaId, status: 'ACTIVE' }, data: { status: 'REVOKED', revokedAt: new Date() } })
      await tx.invitation.updateMany({ where: { mediaId, status: 'PENDING' }, data: { status: 'REVOKED', revokedAt: new Date() } })
      const pol = await tx.accessPolicy.updateMany({ where: { mediaId }, data: { expirationDate: new Date() } })
      if (pol.count === 0) await tx.accessPolicy.create({ data: { mediaId, expirationDate: new Date() } })
      await tx.media.update({ where: { id: mediaId }, data: { storagePath: 'deleted' } })
      await (tx as any).uploadSession?.updateMany({ where: { mediaId }, data: { status: 'ABORTED' } }) // frees the owner's storage quota
      await tx.auditLog.create({ data: { eventType: 'MEDIA_DELETED', userId: ownerId, mediaId, reason: 'owner deleted media; ciphertext removed' } })
    })
    await this.transfer.blobs.remove(key).catch(() => undefined)
    return { deleted: true }
  }
}
