import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException, UnprocessableEntityException } from '@nestjs/common'
import { createHash } from 'crypto'
import { PrismaService } from '../prisma.service.js'
import { MediaE2eeService } from '../media/media-e2ee.service.js'
import { RealtimeService } from '../realtime/realtime.service.js'
import { UUID_RE, isUniqueViolation } from '../common/validation.js'
import { WRAP_ALGORITHM } from '../common/validation.js'
import { verifyMessageSignature, type MessageManifest } from '../common/signature.js'

const MAX_CT_BYTES = 8000 * 4 + 256 // 8000 chars (<= 4 bytes each) + padding + tag
const b64ok = (s: unknown, min: number, max: number) => typeof s === 'string' && s.length <= Math.ceil(max / 3) * 4 && s.length >= Math.ceil(min / 3) * 4 && /^[A-Za-z0-9+/]+={0,2}$/.test(s) && Buffer.from(s, 'base64').toString('base64') === s

export const messageInclude = {
  sender: { select: { id: true, name: true, username: true, avatarUrl: true } },
  media: { select: { id: true, filename: true, mimeType: true, fileSize: true, encryptionAlgorithm: true, encryptionVersion: true } },
}

/**
 * End-to-end encrypted text messages (SECURE_TEXT). The server verifies structure, membership, key state and the sender's signature,
 * and stores ciphertext + per-recipient wrapped keys. It never sees a message key or plaintext. See docs/MESSAGING.md.
 */
@Injectable()
export class SecureMessagesService {
  constructor(private prisma: PrismaService, private e2ee: MediaE2eeService, private rt: RealtimeService) {}

  async send(senderId: string, conversationId: string, m: any) {
    if (!UUID_RE.test(conversationId)) throw new NotFoundException('Conversation not found')
    // Authorization BEFORE payload validation: outsiders learn nothing from validation errors.
    if (!(await this.prisma.conversationMember.findUnique({ where: { conversationId_userId: { conversationId, userId: senderId } } }))) throw new ForbiddenException('Not a member of this conversation')
    if (!m || typeof m !== 'object') throw new BadRequestException('message is required')
    for (const f of ['content', 'plaintext', 'key', 'messageKey']) if (f in m) throw new BadRequestException(`Field "${f}" is not accepted`)
    const id = typeof m.id === 'string' && UUID_RE.test(m.id) ? m.id : null
    if (!id) throw new BadRequestException('message.id must be a UUID chosen by the sender')
    if (!b64ok(m.iv, 12, 12)) throw new BadRequestException('iv must be 12 bytes (base64)')
    if (!b64ok(m.ciphertext, 17, MAX_CT_BYTES)) throw new BadRequestException('ciphertext is missing or too large')
    const senderKeyId = typeof m.senderKeyId === 'string' && UUID_RE.test(m.senderKeyId) ? m.senderKeyId : null
    if (!senderKeyId) throw new BadRequestException('senderKeyId must be a UUID')
    const replyToId = m.replyToId === undefined || m.replyToId === null ? null : (typeof m.replyToId === 'string' && UUID_RE.test(m.replyToId) ? m.replyToId : (() => { throw new BadRequestException('replyToId must be a UUID') })())
    const t = typeof m.signedAt === 'string' ? Date.parse(m.signedAt) : NaN
    if (Number.isNaN(t) || new Date(t).toISOString() !== m.signedAt || Math.abs(Date.now() - t) > 10 * 60_000) throw new BadRequestException('signedAt must be a current ISO-8601 timestamp')
    const ctSha = createHash('sha256').update(Buffer.from(m.ciphertext, 'base64')).digest('hex')

    // Retry-safe: the same sender re-sending the same message id/ciphertext gets the stored message back.
    const existing = await this.prisma.message.findUnique({ where: { id } })
    if (existing) {
      if (existing.senderId === senderId && existing.conversationId === conversationId && existing.ciphertext === m.ciphertext) return this.shape(await this.load(id), senderId)
      throw new ConflictException({ code: 'MESSAGE_ID_EXISTS', message: 'Message id already in use' })
    }

    const { envelopes, recipientIds, memberIds } = await this.e2ee.validateEnvelopes(m.envelopes, conversationId, senderId, true)
    // A message must reach EVERY current member (on an active key). If membership or keys changed since the client looked, it retries.
    for (const uid of memberIds) if (!recipientIds.has(uid)) throw new ConflictException({ code: 'MEMBERS_CHANGED', message: 'Conversation membership changed; fetch current keys and re-encrypt' })
    const senderKey = await this.prisma.userPublicKey.findUnique({ where: { id: senderKeyId } })
    if (!senderKey || senderKey.userId !== senderId || senderKey.status !== 'ACTIVE') throw new ConflictException({ code: 'SENDER_KEY_INACTIVE', message: 'Your signing key is not active' })
    if (senderKey.keyFormat !== 2 || !senderKey.signingPublicKey) throw new ConflictException({ code: 'KEY_UPGRADE_REQUIRED', message: 'Rotate to a key that can sign' })
    if (!envelopes.some((e) => e.recipientId === senderId && e.recipientKeyId === senderKeyId)) throw new BadRequestException('The sender envelope must use the signing key bundle')
    if (replyToId && !(await this.prisma.message.findFirst({ where: { id: replyToId, conversationId }, select: { id: true } }))) throw new BadRequestException('replyToId is not in this conversation')

    const manifest: MessageManifest = { messageId: id, conversationId, senderId, senderKeyId, ciphertextSha256: ctSha, signedAt: m.signedAt, replyToId, recipients: envelopes.map((e) => ({ userId: e.recipientId, keyId: e.recipientKeyId })) }
    if (typeof m.signature !== 'string' || !verifyMessageSignature(manifest, m.signature, senderKey.signingPublicKey)) throw new UnprocessableEntityException({ code: 'SIGNATURE_INVALID', message: 'Sender signature is missing or invalid' })

    try {
      await this.prisma.$transaction(async (tx: any) => {
        await tx.message.create({ data: { id, conversationId, senderId, type: 'SECURE_TEXT', content: null, replyToId, encryptionVersion: 1, ciphertext: m.ciphertext, iv: m.iv, senderKeyId, signature: m.signature, signedAt: new Date(m.signedAt), signedManifest: manifest as any } })
        await tx.messageEnvelope.createMany({ data: envelopes.map((e) => ({ messageId: id, recipientId: e.recipientId, recipientKeyId: e.recipientKeyId, envelopeVersion: e.envelopeVersion, ephemeralPublicKey: e.ephemeralPublicKey, salt: e.salt, iv: e.iv, wrappedKey: e.wrappedKey })) })
        await tx.conversation.update({ where: { id: conversationId }, data: { updatedAt: new Date() } })
      })
    } catch (e) { if (isUniqueViolation(e)) throw new ConflictException({ code: 'MESSAGE_ID_EXISTS', message: 'Message id already in use' }); throw e }
    const saved = await this.load(id)
    await this.rt.publish(conversationId, { t: 'message.new', conversationId, messageId: id, senderId, createdAt: saved.createdAt.toISOString() }).catch(() => undefined)
    return this.shape(saved, senderId)
  }

  private load(id: string) { return this.prisma.message.findUniqueOrThrow({ where: { id }, include: { ...messageInclude, envelopes: true } }) }

  /** Adds, for the REQUESTING user only, their own envelopes and the sender's key so the client can verify and decrypt locally. */
  async attach(messages: any[], userId: string) {
    const secure = messages.filter((m) => m.type === 'SECURE_TEXT' && !m.isDeleted)
    if (!secure.length) return messages.map((m) => this.strip(m))
    const [envs, keys] = await Promise.all([
      this.prisma.messageEnvelope.findMany({ where: { messageId: { in: secure.map((m) => m.id) }, recipientId: userId } }),
      this.prisma.userPublicKey.findMany({ where: { id: { in: [...new Set(secure.map((m) => m.senderKeyId as string))] } } }),
    ])
    const byMsg = new Map<string, any[]>(); for (const e of envs) byMsg.set(e.messageId, [...(byMsg.get(e.messageId) ?? []), e])
    const keyById = new Map<string, any>(keys.map((k: any) => [k.id, k]))
    return messages.map((m) => {
      if (m.type !== 'SECURE_TEXT' || m.isDeleted) return this.strip(m)
      const k = keyById.get(m.senderKeyId)
      return { ...this.strip(m), secure: {
        ciphertext: m.ciphertext, iv: m.iv, senderKeyId: m.senderKeyId, signature: m.signature, signedAt: m.signedAt.toISOString(), manifest: m.signedManifest,
        envelopes: (byMsg.get(m.id) ?? []).map((e: any) => ({ recipientId: e.recipientId, recipientKeyId: e.recipientKeyId, envelopeVersion: e.envelopeVersion, algorithm: WRAP_ALGORITHM, ephemeralPublicKey: e.ephemeralPublicKey, salt: e.salt, iv: e.iv, wrappedKey: e.wrappedKey })),
        senderKey: k ? { id: k.id, userId: k.userId, publicKey: k.publicKey, signingPublicKey: k.signingPublicKey, keyFormat: k.keyFormat, status: k.status } : null,
      } }
    })
  }
  private strip(m: any) { const { ciphertext, iv, signature, signedManifest, signedAt, envelopes, senderKeyId, ...rest } = m; void ciphertext; void iv; void signature; void signedManifest; void signedAt; void envelopes; void senderKeyId; return rest }
  private async shape(m: any, userId: string) { return (await this.attach([m], userId))[0] }

  /** Deleting a secure message erases ciphertext, signature and every wrapped key. */
  async erase(tx: any, messageId: string) {
    await tx.messageEnvelope.deleteMany({ where: { messageId } })
    await tx.message.update({ where: { id: messageId }, data: { isDeleted: true, content: null, ciphertext: null, iv: null, signature: null, signedManifest: null as any } })
  }
}
void ForbiddenException
