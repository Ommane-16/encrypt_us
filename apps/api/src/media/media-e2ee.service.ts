import {
  Injectable, NotFoundException, ForbiddenException, BadRequestException, ConflictException, UnprocessableEntityException,
} from '@nestjs/common'
import { PrismaService } from '../prisma.service.js'
import * as crypto from 'crypto'
import { TransferService } from '../transfer/transfer.service.js'
import { isSha256Hex } from '../transfer/protocol.js'
import { OrganizationsService } from '../organizations/organizations.service.js'
import { checkMediaPolicy, isClassification, rank, type Classification } from '../organizations/classification.js'
import {
  assertUuid, validateEnvelopeInput, expectedCiphertextSize, isUniqueViolation,
  CHUNK_SIZE, FILE_ALGORITHM, WRAP_ALGORITHM, type EnvelopeInput,
} from '../common/validation.js'
import { verifyManifestSignature, sanitizeFilename, type MediaManifest } from '../common/signature.js'

const PRESETS = ['STANDARD', 'HIGH', 'MAXIMUM']

/**
 * Recipient-side-encrypted media (encryptionVersion = 1).
 * The server stores ciphertext + per-recipient wrapped file keys. It never receives a plaintext FEK and holds no
 * recipient private key, so it cannot unwrap an envelope. (It can still deny service, withhold, or serve a
 * *different* ciphertext; clients detect the latter through AEAD authentication with media/recipient context.)
 */
@Injectable()
export class MediaE2eeService {
  constructor(private prisma: PrismaService, private transfer: TransferService, private orgs: OrganizationsService) {}

  // ── helpers ────────────────────────────────────────────────────────────
  private normalizePolicy(p: any) {
    p = p && typeof p === 'object' ? p : {}
    const int = (v: any, min: number, max: number, field: string) => {
      if (v === null || v === undefined || v === '') return null
      const n = Number(v)
      if (!Number.isInteger(n) || n < min || n > max) throw new BadRequestException(`${field} must be an integer between ${min} and ${max}`)
      return n
    }
    let expirationDate: Date | undefined
    if (p.expirationDate) {
      expirationDate = new Date(p.expirationDate)
      const t = expirationDate.getTime()
      if (Number.isNaN(t) || t <= Date.now() || t > Date.now() + 366 * 86400_000) {
        throw new BadRequestException('expirationDate must be in the future and within one year')
      }
    }
    const preset = p.securityPreset ?? 'STANDARD'
    if (!PRESETS.includes(preset)) throw new BadRequestException('Invalid securityPreset')
    const bool = (v: any, d: boolean) => (typeof v === 'boolean' ? v : d)
    return {
      securityPreset: preset,
      expirationDate,
      expirationMode: p.expirationMode === 'AFTER_FIRST_ACCESS' ? 'AFTER_FIRST_ACCESS' : 'AFTER_SEND',
      maxViews: int(p.maxViews, 1, 1000, 'maxViews'),
      maxViewingDurationSecs: int(p.maxViewingDurationSecs, 5, 86400, 'maxViewingDurationSecs'),
      downloadDisabled: bool(p.downloadDisabled, true),
      forwardDisabled: bool(p.forwardDisabled, true),
      watermarkRequired: bool(p.watermarkRequired, true),
      screenshotWarning: bool(p.screenshotWarning, true),
      auditAccess: bool(p.auditAccess, true),
    }
  }

  /** Validates envelopes against the conversation + the recipients' CURRENT active keys. */
  async validateEnvelopes(rawEnvelopes: any, conversationId: string, ownerId: string, requireOwnerEnvelope: boolean) {
    if (!Array.isArray(rawEnvelopes) || rawEnvelopes.length < 1 || rawEnvelopes.length > 500) {
      throw new BadRequestException('envelopes must be an array of 1-500 items')
    }
    const envelopes: EnvelopeInput[] = rawEnvelopes.map((e, i) => validateEnvelopeInput(e, i))

    const members = await this.prisma.conversationMember.findMany({ where: { conversationId }, select: { userId: true } })
    const memberIds = new Set<string>(members.map((m: any) => m.userId))
    if (!memberIds.has(ownerId)) throw new ForbiddenException('Not a member of this conversation')

    const seen = new Set<string>()
    for (const e of envelopes) {
      if (!memberIds.has(e.recipientId)) throw new ForbiddenException('Recipient is not a member of this conversation')
      const dup = `${e.recipientId}:${e.recipientKeyId}`
      if (seen.has(dup)) throw new BadRequestException('Duplicate envelope for the same recipient key')
      seen.add(dup)
    }
    const recipientIds = new Set(envelopes.map((e) => e.recipientId))
    if (requireOwnerEnvelope && !recipientIds.has(ownerId)) {
      throw new UnprocessableEntityException({ code: 'OWNER_ENVELOPE_REQUIRED', message: 'The sender must also hold an envelope (needed to re-open media and create links)' })
    }

    const keys = await this.prisma.userPublicKey.findMany({ where: { id: { in: envelopes.map((e) => e.recipientKeyId) } } })
    const keyById = new Map<string, any>(keys.map((k: any) => [k.id, k]))
    for (const e of envelopes) {
      const k = keyById.get(e.recipientKeyId)
      if (!k || k.userId !== e.recipientId) throw new BadRequestException('Envelope references an unknown key for that recipient')
      if (k.status !== 'ACTIVE') throw new ConflictException({ code: 'RECIPIENT_KEY_INACTIVE', message: 'A recipient key was rotated or revoked; fetch current keys and re-wrap', recipientId: e.recipientId })
    }
    return { envelopes, recipientIds, memberIds }
  }

  // ── finalize: link an already-uploaded (chunked, completed) ciphertext object to a media record + envelopes, one transaction ──
  async finalize(ownerId: string, meta: any) {
    if (!meta || typeof meta !== 'object') throw new BadRequestException('metadata is required')
    // A plaintext FEK must never be sent. Reject loudly so a buggy/old client cannot silently downgrade.
    for (const f of ['clientKeyMaterial', 'fek', 'fileKey', 'key', 'keyB64', 'nonce', 'ciphertextSha256']) {
      if (f in meta) throw new BadRequestException(`Field "${f}" is not accepted${f === 'ciphertextSha256' ? ' (use partsRoot)' : ': file keys must never be sent to the server'}`)
    }

    const mediaId = assertUuid(meta.mediaId, 'mediaId')
    const conversationId = assertUuid(meta.conversationId, 'conversationId')
    const uploadId = assertUuid(meta.uploadId, 'uploadId')
    if (meta.encryptionVersion !== 1 || meta.fileAlgorithm !== FILE_ALGORITHM) throw new BadRequestException('Unsupported encryption version or algorithm')
    if (meta.chunkSize !== CHUNK_SIZE) throw new BadRequestException('Unsupported chunk size')
    if (!isSha256Hex(meta.partsRoot)) throw new BadRequestException('partsRoot must be 64 hex chars')
    const partsRoot: string = meta.partsRoot

    const plaintextSize = Number(meta.plaintextSize)
    if (!Number.isInteger(plaintextSize) || plaintextSize < 1) throw new BadRequestException('plaintextSize must be a positive integer')
    const expected = expectedCiphertextSize(plaintextSize)

    // The uploaded object must exist, be the caller's, be fully assembled, and agree with every declared size/digest.
    const up = await this.transfer.getCompleted(ownerId, uploadId)
    if (!up) throw new UnprocessableEntityException({ code: 'INCOMPLETE_UPLOAD', message: 'Upload not found or not completed' })
    if (up.partsRoot !== partsRoot || Number(up.plaintextSize) !== plaintextSize || Number(up.ciphertextSize) !== expected || Number(meta.ciphertextSize) !== expected) {
      throw new UnprocessableEntityException({ code: 'INCOMPLETE_UPLOAD', message: 'Uploaded object does not match the declared size or digest' })
    }
    if (!up.storageKey || (await this.transfer.blobs.size(up.storageKey)) !== expected) {
      throw new UnprocessableEntityException({ code: 'INCOMPLETE_UPLOAD', message: 'Stored object is missing or has the wrong size' })
    }

    // Signed values are stored VERBATIM: invalid ones are rejected rather than silently rewritten (a rewrite would void the signature).
    const filename = typeof meta.filename === 'string' ? meta.filename : ''
    if (!filename || filename !== sanitizeFilename(filename)) throw new BadRequestException('filename must be a plain, already-sanitised file name')
    const mimeType = meta.mimeType
    if (typeof mimeType !== 'string' || !/^[\w.+-]+\/[\w.+-]+$/.test(mimeType) || mimeType.length > 127) throw new BadRequestException('Invalid mimeType')

    const policy = this.normalizePolicy(meta.policy)
    const { envelopes, recipientIds } = await this.validateEnvelopes(meta.envelopes, conversationId, ownerId, true)
    if (recipientIds.size < 2) throw new UnprocessableEntityException({ code: 'NO_RECIPIENTS', message: 'At least one recipient other than the sender is required' })

    // Organization policy: media sent in an organization conversation carries a classification whose rules are enforced here.
    let classification: Classification | null = null
    const octx = await this.orgs.contextForConversation(conversationId, ownerId)
    if (octx) {
      const requested = meta.classification ?? octx.org.defaultClassification
      if (!isClassification(requested)) throw new BadRequestException('Invalid classification')
      if (rank(requested) < rank(octx.org.defaultClassification as Classification)) {
        throw new UnprocessableEntityException({ code: 'POLICY_VIOLATION', message: `This organization requires at least ${octx.org.defaultClassification}` })
      }
      const roles = await this.orgs.roles(octx.org.id, [...recipientIds])
      const problems = checkMediaPolicy(requested, { downloadDisabled: policy.downloadDisabled, maxViewingDurationSecs: policy.maxViewingDurationSecs }, [...roles.values()].includes('EXTERNAL'))
      if (problems.length) throw new UnprocessableEntityException({ code: 'POLICY_VIOLATION', message: problems.join('; ') })
      classification = requested
    } else if (meta.classification !== undefined && meta.classification !== null) {
      throw new BadRequestException('Classification applies to organization conversations only')
    }

    // Sender authentication: the manifest must be signed by the SENDER'S ACTIVE format-2 signing key.
    const senderKeyId = assertUuid(meta.senderKeyId, 'senderKeyId')
    const senderKey = await this.prisma.userPublicKey.findUnique({ where: { id: senderKeyId } })
    if (!senderKey || senderKey.userId !== ownerId || senderKey.status !== 'ACTIVE') throw new ConflictException({ code: 'SENDER_KEY_INACTIVE', message: 'Your signing key is not active' })
    if (senderKey.keyFormat !== 2 || !senderKey.signingPublicKey) throw new ConflictException({ code: 'KEY_UPGRADE_REQUIRED', message: 'Your key cannot sign media; rotate to a new key first' })
    if (!envelopes.some((e) => e.recipientId === ownerId && e.recipientKeyId === senderKeyId)) throw new BadRequestException('The sender envelope must use the signing key bundle')
    const signedAt = meta.signedAt
    const t = typeof signedAt === 'string' ? Date.parse(signedAt) : NaN
    // The window is generous because signing happens after a (possibly long, resumed) upload.
    if (Number.isNaN(t) || new Date(t).toISOString() !== signedAt || Math.abs(Date.now() - t) > 30 * 60_000) throw new BadRequestException('signedAt must be a current ISO-8601 timestamp')
    const manifest: MediaManifest = {
      mediaId, conversationId, senderId: ownerId, senderKeyId, partsRoot, plaintextSize, filename, mimeType, signedAt,
      recipients: envelopes.map((e) => ({ userId: e.recipientId, keyId: e.recipientKeyId })),
    }
    if (typeof meta.signature !== 'string' || !verifyManifestSignature(manifest, meta.signature, senderKey.signingPublicKey)) {
      throw new UnprocessableEntityException({ code: 'SIGNATURE_INVALID', message: 'Sender signature is missing or invalid' })
    }

    // Retry-safe: the same owner re-finalizing the same object for the same media id gets the existing record.
    const existing = await this.prisma.media.findUnique({ where: { id: mediaId } })
    if (existing) {
      if (existing.ownerId === ownerId && existing.ciphertextHash === partsRoot && existing.encryptionVersion === 1) return this.summary(existing, true)
      throw new ConflictException({ code: 'MEDIA_ID_EXISTS', message: 'Media id already in use' })
    }

    try {
      await this.prisma.$transaction(async (tx: any) => {
        await this.transfer.attach(tx, ownerId, uploadId, mediaId)
        await tx.media.create({
          data: {
            id: mediaId, ownerId, filename, mimeType, fileSize: BigInt(plaintextSize), ciphertextHash: partsRoot,
            encryptionAlgorithm: FILE_ALGORITHM, nonce: null, storagePath: up.storageKey,
            encryptionVersion: 1, ciphertextSize: BigInt(expected), chunkSize: CHUNK_SIZE,
            senderKeyId, senderSignature: meta.signature, signedManifest: manifest, classification,
          },
        })
        await tx.accessPolicy.create({ data: { mediaId, ...policy } })
        for (const rid of recipientIds) {
          if (rid === ownerId) continue
          await tx.mediaRecipient.create({ data: { mediaId, recipientId: rid } })
        }
        await tx.mediaKeyEnvelope.createMany({
          data: envelopes.map((e) => ({
            mediaId, recipientId: e.recipientId, recipientKeyId: e.recipientKeyId, envelopeVersion: e.envelopeVersion,
            algorithm: WRAP_ALGORITHM, ephemeralPublicKey: e.ephemeralPublicKey, salt: e.salt, iv: e.iv, wrappedKey: e.wrappedKey,
          })),
        })
        await tx.auditLog.create({ data: { eventType: 'MEDIA_UPLOADED', userId: ownerId, mediaId, reason: `e2ee v1 chunked; envelopes=${envelopes.length}` } })
      })
    } catch (err: any) {
      if (isUniqueViolation(err)) throw new ConflictException({ code: 'MEDIA_ID_EXISTS', message: 'Media id already in use' })
      throw err
    }
    return this.summary({ id: mediaId, filename, mimeType, fileSize: plaintextSize, ciphertextSize: expected, ownerId }, false, envelopes.length)
  }

  private summary(m: any, idempotent: boolean, envelopeCount?: number) {
    return {
      id: m.id, filename: m.filename, mimeType: m.mimeType, fileSize: Number(m.fileSize), ciphertextSize: Number(m.ciphertextSize),
      encryptionVersion: 1, idempotent, ...(envelopeCount !== undefined ? { envelopeCount } : {}),
    }
  }

  // ── add / re-grant envelopes after upload ──────────────────────────────
  async addEnvelopes(mediaId: string, ownerId: string, body: any) {
    assertUuid(mediaId, 'mediaId')
    const conversationId = assertUuid(body?.conversationId, 'conversationId')
    const media = await this.prisma.media.findUnique({ where: { id: mediaId }, include: { message: { select: { conversationId: true } } } })
    if (!media) throw new NotFoundException('Media not found')
    if (media.ownerId !== ownerId) throw new ForbiddenException('Only the owner can share this media')
    if (media.encryptionVersion !== 1) throw new ConflictException('Legacy media cannot receive recipient envelopes')
    if (media.message && media.message.conversationId !== conversationId) throw new ForbiddenException('Media belongs to a different conversation')

    const { envelopes } = await this.validateEnvelopes(body?.envelopes, conversationId, ownerId, false)

    return this.prisma.$transaction(async (tx: any) => {
      const out: Array<{ recipientId: string; recipientKeyId: string; result: 'created' | 'unchanged' | 'regranted' }> = []
      for (const e of envelopes) {
        const existing = await tx.mediaKeyEnvelope.findUnique({
          where: { mediaId_recipientId_recipientKeyId: { mediaId, recipientId: e.recipientId, recipientKeyId: e.recipientKeyId } },
        })
        let result: 'created' | 'unchanged' | 'regranted'
        if (!existing) {
          await tx.mediaKeyEnvelope.create({
            data: { mediaId, recipientId: e.recipientId, recipientKeyId: e.recipientKeyId, envelopeVersion: e.envelopeVersion, algorithm: WRAP_ALGORITHM, ephemeralPublicKey: e.ephemeralPublicKey, salt: e.salt, iv: e.iv, wrappedKey: e.wrappedKey },
          })
          result = 'created'
        } else if (existing.status === 'ACTIVE') {
          const same = existing.ephemeralPublicKey === e.ephemeralPublicKey && existing.salt === e.salt && existing.iv === e.iv && existing.wrappedKey === e.wrappedKey
          if (!same) throw new ConflictException({ code: 'ENVELOPE_EXISTS', message: 'A different envelope already exists for this recipient key', recipientId: e.recipientId })
          result = 'unchanged' // identical retry
        } else {
          await tx.mediaKeyEnvelope.update({
            where: { id: existing.id },
            data: { status: 'ACTIVE', revokedAt: null, ephemeralPublicKey: e.ephemeralPublicKey, salt: e.salt, iv: e.iv, wrappedKey: e.wrappedKey },
          })
          result = 'regranted'
        }
        if (e.recipientId !== ownerId) {
          await tx.mediaRecipient.upsert({
            where: { mediaId_recipientId: { mediaId, recipientId: e.recipientId } },
            update: result === 'regranted' ? { isRevoked: false } : {},
            create: { mediaId, recipientId: e.recipientId },
          })
        }
        if (result !== 'unchanged') {
          await tx.auditLog.create({ data: { eventType: result === 'regranted' ? 'MEDIA_ENVELOPE_REGRANTED' : 'MEDIA_ENVELOPE_ADDED', userId: ownerId, mediaId, reason: `recipient=${e.recipientId}` } })
        }
        out.push({ recipientId: e.recipientId, recipientKeyId: e.recipientKeyId, result })
      }
      return { mediaId, results: out }
    })
  }

  // ── authorization shared by envelope fetch / open / ciphertext ─────────
  private async authorize(db: any, mediaId: string, userId: string) {
    const media = await db.media.findUnique({
      where: { id: mediaId },
      include: { policies: true, owner: { select: { id: true, name: true, username: true } } },
    })
    if (!media) throw new NotFoundException('Media not found')
    if (media.encryptionVersion !== 1) {
      throw new ConflictException({ code: 'LEGACY_MEDIA', message: 'This item uses the legacy server-key path and is NOT end-to-end encrypted' })
    }
    const isOwner = media.ownerId === userId
    const recipient = await db.mediaRecipient.findUnique({ where: { mediaId_recipientId: { mediaId, recipientId: userId } } })
    if (!isOwner && !recipient) throw new ForbiddenException('Not authorized')
    if (!isOwner && recipient.isRevoked) throw new ForbiddenException('Access revoked')
    const policy = media.policies[0] ?? null
    if (policy?.expirationDate && new Date(policy.expirationDate) < new Date()) throw new ForbiddenException('Media has expired')
    return { media, isOwner, recipient, policy }
  }

  private async myEnvelopes(db: any, mediaId: string, userId: string) {
    const rows = await db.mediaKeyEnvelope.findMany({
      where: { mediaId, recipientId: userId, status: 'ACTIVE', recipientKey: { status: { not: 'REVOKED' } } },
      include: { recipientKey: { select: { id: true, version: true, status: true } } },
      orderBy: { createdAt: 'desc' },
    })
    if (!rows.length) throw new NotFoundException({ code: 'ENVELOPE_MISSING', message: 'No usable key envelope for you on this media' })
    return rows.map((r: any) => ({
      id: r.id, mediaId: r.mediaId, recipientId: r.recipientId, recipientKeyId: r.recipientKeyId,
      recipientKeyVersion: r.recipientKey.version, recipientKeyStatus: r.recipientKey.status,
      envelopeVersion: r.envelopeVersion, algorithm: r.algorithm,
      ephemeralPublicKey: r.ephemeralPublicKey, salt: r.salt, iv: r.iv, wrappedKey: r.wrappedKey, createdAt: r.createdAt,
    }))
  }

  /** The caller's OWN envelopes only (recipient derived from the session, never from the request). */
  async getMyEnvelopes(mediaId: string, userId: string) {
    assertUuid(mediaId, 'mediaId')
    await this.authorize(this.prisma, mediaId, userId)
    return { mediaId, envelopes: await this.myEnvelopes(this.prisma, mediaId, userId) }
  }

  // ── open: enforce policy atomically, count the view, return metadata + MY envelopes ──
  async open(mediaId: string, userId: string, ipAddress?: string) {
    assertUuid(mediaId, 'mediaId')
    return this.prisma.$transaction(async (tx: any) => {
      const { media, isOwner, recipient, policy } = await this.authorize(tx, mediaId, userId)
      const envelopes = await this.myEnvelopes(tx, mediaId, userId)

      let mediaRecipientId: string
      if (isOwner) {
        mediaRecipientId = (await tx.mediaRecipient.upsert({ where: { mediaId_recipientId: { mediaId, recipientId: userId } }, update: {}, create: { mediaId, recipientId: userId } })).id
      } else {
        mediaRecipientId = recipient.id
        const where: any = { id: recipient.id, isRevoked: false }
        if (policy?.maxViews != null) where.viewCount = { lt: policy.maxViews }
        // Single conditional UPDATE: concurrent opens cannot exceed the limit.
        const res = await tx.mediaRecipient.updateMany({ where, data: { viewCount: { increment: 1 } } })
        if (res.count !== 1) throw new ForbiddenException(policy?.maxViews != null ? 'View limit reached' : 'Access revoked')
        await tx.mediaRecipient.updateMany({ where: { id: recipient.id, firstAccessAt: null }, data: { firstAccessAt: new Date() } })
      }

      let device = await tx.device.findFirst({ where: { userId, name: 'Web Browser' } })
      if (!device) device = await tx.device.create({ data: { userId, name: 'Web Browser', os: 'Web', appVersion: '1.0.0' } })
      const session = await tx.viewingSession.create({ data: { mediaRecipientId, userId, deviceId: device.id, ipAddress, status: 'VIEWING' } })
      await tx.auditLog.create({ data: { eventType: 'MEDIA_VIEWED', userId, mediaId, sessionId: session.id, ipAddress } })

      return {
        sessionId: session.id,
        media: {
          id: media.id, filename: media.filename, mimeType: media.mimeType, fileSize: Number(media.fileSize),
          ciphertextSize: Number(media.ciphertextSize), partsRoot: media.ciphertextHash,
          encryptionVersion: 1, fileAlgorithm: media.encryptionAlgorithm, chunkSize: media.chunkSize, owner: media.owner,
        },
        envelopes,
        policy,
        // Sender authentication material (all public). `signedManifest` is null only for media created before sender signing existed.
        signature: media.senderSignature ? { signature: media.senderSignature, manifest: media.signedManifest } : null,
        senderKey: media.senderKeyId ? await this.publicKeyView(tx, media.senderKeyId) : null,
      }
    })
  }

  private async publicKeyView(db: any, keyId: string) {
    const k = await db.userPublicKey.findUnique({ where: { id: keyId } })
    if (!k) return null
    return { id: k.id, userId: k.userId, version: k.version, status: k.status, keyFormat: k.keyFormat ?? 1, publicKey: k.publicKey, signingPublicKey: k.signingPublicKey ?? null, fingerprint: k.fingerprint }
  }

  /**
   * Ciphertext only, tied to a live viewing session. Re-checks revocation/expiry on EVERY ranged request; does NOT count another view
   * (retry-safe). Returns a handle for streaming; the file is never read whole into memory.
   */
  async openCiphertext(mediaId: string, userId: string, sessionIdRaw: string) {
    assertUuid(mediaId, 'mediaId')
    const sessionId = assertUuid(sessionIdRaw, 'session')
    const session = await this.prisma.viewingSession.findUnique({ where: { id: sessionId }, include: { mediaRecipient: true } })
    if (!session || session.userId !== userId || session.mediaRecipient.mediaId !== mediaId) throw new ForbiddenException('Invalid viewing session')
    if (session.status !== 'VIEWING') throw new ForbiddenException('Viewing session has ended')

    const { media, isOwner, policy } = await this.authorize(this.prisma, mediaId, userId)
    if (!isOwner) await this.myEnvelopes(this.prisma, mediaId, userId) // key revocation also stops delivery
    const windowSecs = (policy?.maxViewingDurationSecs ?? 3600) + 120
    if (Date.now() - new Date(session.startedAt).getTime() > windowSecs * 1000) throw new ForbiddenException('Secure session expired')

    const size = Number(media.ciphertextSize)
    const onDisk = await this.transfer.blobs.size(media.storagePath)
    if (onDisk === null) throw new NotFoundException('File binary not found')
    if (onDisk !== size) throw new UnprocessableEntityException({ code: 'OBJECT_CORRUPT', message: 'Stored object does not match its record' })
    return { size, etag: media.ciphertextHash, open: (start: number, end: number) => this.transfer.blobs.openRange(media.storagePath, start, end) }
  }
}
