import { HttpException, Injectable, Logger, OnModuleInit, OnModuleDestroy } from '@nestjs/common'
import { createHash } from 'crypto'
import { PrismaService } from '../prisma.service.js'
import { LocalBlobStore, type BlobStore } from './blob-store.js'
import { partCount, partLength, totalCiphertextSize, partsDigestRoot, isSha256Hex } from './protocol.js'
import { UUID_RE, isUniqueViolation } from '../common/validation.js'
import * as path from 'path'

export class TransferError extends HttpException {
  constructor(status: number, readonly code: string, message?: string) { super({ code, message: message ?? code, statusCode: status }, status) }
}

export interface TransferLimits {
  maxFileBytes: number; maxActiveSessionsPerUser: number; maxStoredBytesPerUser: number; sessionTtlMs: number; assemblyLeaseMs: number
}
export const defaultLimits = (env: NodeJS.ProcessEnv = process.env): TransferLimits => ({
  maxFileBytes: Number(env.TRANSFER_MAX_FILE_BYTES) || 5 * 1024 ** 3,
  maxActiveSessionsPerUser: Number(env.TRANSFER_MAX_ACTIVE_UPLOADS) || 5,
  maxStoredBytesPerUser: Number(env.TRANSFER_USER_QUOTA_BYTES) || 20 * 1024 ** 3,
  sessionTtlMs: (Number(env.TRANSFER_SESSION_TTL_HOURS) || 24) * 3600_000,
  assemblyLeaseMs: 5 * 60_000,
})

export interface UploadStatusDto {
  state: 'open' | 'complete'; uploadId: string; plaintextSize: number; ciphertextSize: number; partCount: number
  ackedContiguous: number; partHashes: Record<string, string>; expiresAt: number; partsRoot?: string
}
const ACTIVE = ['OPEN', 'ASSEMBLING']

/**
 * Durable, multi-instance-safe upload coordinator. All state (sessions, acknowledged parts, completion) is in PostgreSQL:
 *  - quota/active-session limits are enforced under a per-user advisory lock (pg_advisory_xact_lock);
 *  - a part is acknowledged by an INSERT guarded by the (uploadId, partIndex) primary key, taken under FOR SHARE on the session row;
 *  - completion is claimed with one conditional UPDATE (OPEN -> ASSEMBLING), so exactly one instance assembles;
 *  - there are no in-process mutexes. Ciphertext bytes go through the BlobStore (a shared durable volume or object store).
 */
@Injectable()
export class TransferService implements OnModuleInit, OnModuleDestroy {
  private readonly log = new Logger('Transfer')
  readonly blobs: BlobStore
  readonly limits: TransferLimits
  now: () => number = Date.now
  private timer?: NodeJS.Timeout

  constructor(private prisma: PrismaService) {
    const root = process.env.TRANSFER_STORAGE_PATH || path.join(process.cwd(), 'storage', 'transfer')
    const store = new LocalBlobStore(root, [process.env.MEDIA_STORAGE_PATH || path.join(process.cwd(), 'storage', 'media')])
    this.blobs = store
    this.limits = defaultLimits()
  }

  async onModuleInit() {
    await (this.blobs as LocalBlobStore).init?.()
    if (process.env.NODE_ENV !== 'test') {
      this.timer = setInterval(() => { this.cleanupExpired().catch((e) => this.log.warn(`cleanup failed: ${e?.message}`)) }, 10 * 60_000)
      this.timer.unref()
    }
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer) }

  private assertId(id: string) { if (typeof id !== 'string' || !UUID_RE.test(id)) throw new TransferError(404, 'NOT_FOUND') }

  private async own(userId: string, id: string) {
    this.assertId(id)
    const s = await this.prisma.uploadSession.findUnique({ where: { id } })
    if (!s || s.ownerId !== userId) throw new TransferError(404, 'NOT_FOUND') // never reveal other users' sessions
    return s
  }

  // ── create (quota enforced under an advisory lock so concurrent creates cannot slip past) ─────────────
  async create(userId: string, plaintextSize: unknown): Promise<UploadStatusDto> {
    if (typeof plaintextSize !== 'number' || !Number.isSafeInteger(plaintextSize) || plaintextSize < 1) throw new TransferError(400, 'INVALID_SIZE')
    if (plaintextSize > this.limits.maxFileBytes) throw new TransferError(413, 'TOO_LARGE')
    const ct = totalCiphertextSize(plaintextSize), t = this.now()
    const created = await this.prisma.$transaction(async (tx: any) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${'upload:' + userId}))`
      const rows: Array<{ sessions: bigint; bytes: bigint | null }> = await tx.$queryRaw`
        SELECT COUNT(*) FILTER (WHERE status IN ('OPEN','ASSEMBLING') AND "expiresAt" > ${new Date(t)}) AS sessions,
               COALESCE(SUM("ciphertextSize") FILTER (WHERE status = 'ATTACHED' OR "expiresAt" > ${new Date(t)}), 0) AS bytes
          FROM "UploadSession" WHERE "ownerId" = ${userId} AND status <> 'ABORTED'`
      const sessions = Number(rows[0].sessions), bytes = Number(rows[0].bytes ?? 0)
      if (sessions >= this.limits.maxActiveSessionsPerUser) throw new TransferError(429, 'TOO_MANY_UPLOADS')
      if (bytes + ct > this.limits.maxStoredBytesPerUser) throw new TransferError(413, 'QUOTA_EXCEEDED')
      return tx.uploadSession.create({ data: { ownerId: userId, plaintextSize: BigInt(plaintextSize), ciphertextSize: BigInt(ct), partCount: partCount(plaintextSize), expiresAt: new Date(t + this.limits.sessionTtlMs) } })
    })
    return this.dto(created, [])
  }

  private dto(s: any, parts: Array<{ partIndex: number; sha256: string }>): UploadStatusDto {
    const have = new Map(parts.map((p) => [p.partIndex, p.sha256]))
    let acked = 0; while (acked < s.partCount && have.has(acked)) acked++
    const partHashes: Record<string, string> = {}; for (const [k, v] of have) partHashes[String(k)] = v
    const done = s.status === 'COMPLETE' || s.status === 'ATTACHED'
    return {
      state: done ? 'complete' : 'open', uploadId: s.id, plaintextSize: Number(s.plaintextSize), ciphertextSize: Number(s.ciphertextSize), partCount: s.partCount,
      ackedContiguous: done ? s.partCount : acked, partHashes, expiresAt: s.expiresAt.getTime(), ...(s.partsRoot ? { partsRoot: s.partsRoot } : {}),
    }
  }

  async status(userId: string, id: string): Promise<UploadStatusDto> {
    const s = await this.own(userId, id)
    if (s.status === 'ABORTED') throw new TransferError(404, 'NOT_FOUND')
    if (s.status !== 'ATTACHED' && s.expiresAt.getTime() <= this.now()) throw new TransferError(410, 'EXPIRED')
    const parts = await this.prisma.uploadPart.findMany({ where: { uploadId: id }, select: { partIndex: true, sha256: true } })
    return this.dto(s, parts)
  }

  // ── one part: streamed to the BlobStore, length + SHA-256 verified, then acknowledged in the database ─────
  async putPart(userId: string, id: string, k: number, body: AsyncIterable<Uint8Array>, declaredSha256: string): Promise<{ duplicate: boolean }> {
    const s = await this.own(userId, id)
    if (s.status !== 'OPEN') throw new TransferError(s.status === 'ABORTED' ? 404 : 409, s.status === 'ABORTED' ? 'NOT_FOUND' : 'NOT_OPEN')
    if (s.expiresAt.getTime() <= this.now()) throw new TransferError(410, 'EXPIRED')
    if (!Number.isInteger(k) || k < 0 || k >= s.partCount) throw new TransferError(400, 'INVALID_PART_INDEX')
    if (!isSha256Hex(declaredSha256)) throw new TransferError(400, 'INVALID_DIGEST')
    const expected = partLength(k, Number(s.plaintextSize))
    const hash = createHash('sha256'); let len = 0
    async function* counted() {
      for await (const chunk of body) {
        len += chunk.length
        if (len > expected) throw new TransferError(413, 'PART_TOO_LARGE')
        hash.update(chunk); yield chunk
      }
    }
    const tmp = await this.blobs.writeTemp(counted())
    let committed = false
    try {
      if (len !== expected) throw new TransferError(422, 'PART_SIZE_MISMATCH')
      const sha = hash.digest('hex')
      if (sha !== declaredSha256) throw new TransferError(422, 'PART_DIGEST_MISMATCH')

      const existing = await this.prisma.uploadPart.findUnique({ where: { uploadId_partIndex: { uploadId: id, partIndex: k } } })
      if (existing) { if (existing.sha256 === sha) return { duplicate: true }; throw new TransferError(409, 'PART_CONFLICT') }

      await this.blobs.commitPart(tmp.tempKey, id, k, sha); committed = true // durable BEFORE it is acknowledged
      try {
        await this.prisma.$transaction(async (tx: any) => {
          const r: Array<{ status: string }> = await tx.$queryRaw`SELECT status FROM "UploadSession" WHERE id = ${id} FOR SHARE`
          if (!r[0] || r[0].status !== 'OPEN') throw new TransferError(409, 'NOT_OPEN')
          await tx.uploadPart.create({ data: { uploadId: id, partIndex: k, sha256: sha, size: len } })
        })
      } catch (e: any) {
        if (isUniqueViolation(e)) { // lost a race with an identical concurrent PUT, or with a different one
          const now = await this.prisma.uploadPart.findUnique({ where: { uploadId_partIndex: { uploadId: id, partIndex: k } } })
          if (now?.sha256 === sha) return { duplicate: true }
          throw new TransferError(409, 'PART_CONFLICT')
        }
        throw e
      }
      return { duplicate: false }
    } finally { await tmp.discard(); void committed }
  }

  // ── complete: exactly one caller wins the OPEN -> ASSEMBLING claim ───────────────────────────────────────
  async complete(userId: string, id: string, partsRoot: unknown) {
    if (!isSha256Hex(partsRoot)) throw new TransferError(400, 'INVALID_DIGEST')
    const s0 = await this.own(userId, id)
    if (s0.status === 'COMPLETE' || s0.status === 'ATTACHED') {
      if (s0.partsRoot === partsRoot) return this.completion(s0)
      throw new TransferError(409, 'ROOT_CONFLICT')
    }
    const now = new Date(this.now()), stale = new Date(this.now() - this.limits.assemblyLeaseMs)
    const claimed = await this.prisma.uploadSession.updateMany({
      where: { id, ownerId: userId, expiresAt: { gt: now }, OR: [{ status: 'OPEN' }, { status: 'ASSEMBLING', updatedAt: { lt: stale } }] },
      data: { status: 'ASSEMBLING', updatedAt: now },
    })
    if (claimed.count !== 1) {
      const s = await this.own(userId, id)
      if (s.expiresAt.getTime() <= this.now() && s.status === 'OPEN') throw new TransferError(410, 'EXPIRED')
      if (s.status === 'COMPLETE' || s.status === 'ATTACHED') { if (s.partsRoot === partsRoot) return this.completion(s); throw new TransferError(409, 'ROOT_CONFLICT') }
      throw new TransferError(409, 'BUSY') // another request is assembling this upload
    }
    const reopen = () => this.prisma.uploadSession.updateMany({ where: { id, status: 'ASSEMBLING' }, data: { status: 'OPEN', updatedAt: new Date(this.now()) } })
    const parts = await this.prisma.uploadPart.findMany({ where: { uploadId: id }, orderBy: { partIndex: 'asc' } })
    const have = new Map(parts.map((p: any) => [p.partIndex, p.sha256 as string]))
    const ordered: Array<{ index: number; sha256: string }> = []
    for (let k = 0; k < s0.partCount; k++) {
      const h = have.get(k); if (!h) { await reopen(); throw new TransferError(409, 'INCOMPLETE', `missing part ${k}`) }
      ordered.push({ index: k, sha256: h })
    }
    if (partsDigestRoot(ordered.map((p) => p.sha256)) !== partsRoot) { await reopen(); throw new TransferError(422, 'ROOT_MISMATCH') }
    let key: string
    try { key = await this.blobs.assemble(id, ordered, Number(s0.ciphertextSize)) }
    catch (e: any) { await reopen(); this.log.error(`assembly failed for ${id}: ${e?.message}`); throw new TransferError(500, 'ASSEMBLY_FAILED') }
    const done = await this.prisma.uploadSession.update({ where: { id }, data: { status: 'COMPLETE', partsRoot, storageKey: key, completedAt: new Date(this.now()), updatedAt: new Date(this.now()) } })
    await this.blobs.removeParts(id).catch(() => {})
    return this.completion(done)
  }
  private completion(s: any) { return { id: s.id, ciphertextSize: Number(s.ciphertextSize), partsRoot: s.partsRoot as string } }

  async abort(userId: string, id: string) {
    const s = await this.own(userId, id)
    if (s.status === 'ATTACHED') throw new TransferError(409, 'ALREADY_ATTACHED')
    await this.discard(s.id)
  }

  /** Removes a (non-attached) upload and its bytes. Idempotent. */
  private async discard(id: string) {
    const s = await this.prisma.uploadSession.findUnique({ where: { id } })
    if (!s || s.status === 'ATTACHED') return
    await this.prisma.uploadSession.updateMany({ where: { id, status: { not: 'ATTACHED' } }, data: { status: 'ABORTED' } })
    await this.blobs.removeParts(id).catch(() => {})
    if (s.storageKey) await this.blobs.remove(s.storageKey).catch(() => {})
    await this.prisma.uploadSession.deleteMany({ where: { id, status: 'ABORTED' } })
  }

  /** Expired/abandoned uploads (never attached to a media record). Safe to run on every instance. */
  async cleanupExpired(): Promise<{ removed: number }> {
    const rows = await this.prisma.uploadSession.findMany({ where: { status: { not: 'ATTACHED' }, expiresAt: { lt: new Date(this.now()) } }, select: { id: true }, take: 500 })
    for (const r of rows) await this.discard(r.id)
    await (this.blobs as LocalBlobStore).sweepTemp?.(6 * 3600_000)
    return { removed: rows.length }
  }

  // ── used by media finalisation ───────────────────────────────────────────────────────────────────────
  /** The caller's own completed (or already attached) upload, or null. */
  async getCompleted(userId: string, uploadId: string) {
    this.assertId(uploadId)
    const s = await this.prisma.uploadSession.findUnique({ where: { id: uploadId } })
    if (!s || s.ownerId !== userId || (s.status !== 'COMPLETE' && s.status !== 'ATTACHED') || !s.partsRoot || !s.storageKey) return null
    return { id: s.id, ownerId: s.ownerId, partsRoot: s.partsRoot, plaintextSize: Number(s.plaintextSize), ciphertextSize: Number(s.ciphertextSize), storageKey: s.storageKey, status: s.status }
  }

  /** Marks a COMPLETE upload as attached to a media row, inside the caller's transaction. */
  async attach(tx: any, userId: string, uploadId: string, mediaId: string) {
    const r = await tx.uploadSession.updateMany({ where: { id: uploadId, ownerId: userId, status: 'COMPLETE', mediaId: null }, data: { status: 'ATTACHED', mediaId } })
    if (r.count !== 1) throw new TransferError(409, 'UPLOAD_NOT_READY')
  }
}
