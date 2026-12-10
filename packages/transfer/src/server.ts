/**
 * Server-side upload/object storage for the chunked E2EE transfer protocol. Dependency-free (node:*) so it can be wrapped by the NestJS
 * controllers or the plain `createTransferHandler`. It only ever sees CIPHERTEXT.
 *
 * Guarantees (each covered in test/transfer.test.ts):
 *  - bounded memory: parts stream to disk through backpressure; nothing is buffered whole;
 *  - each part's length and SHA-256 are verified while streaming; a stored part can never be replaced by different bytes (409);
 *  - parts are fsync'd and atomically renamed before they are acknowledged (survives crash/restart: state is the directory);
 *  - duplicate / out-of-order parts are safe; completion requires every part and the client-supplied `partsRoot`;
 *  - ownership: every operation is scoped to the authenticated user; other users get 404;
 *  - quotas, max size, per-user active-session cap, session expiry and cleanup of abandoned uploads.
 * Limits: per-upload locking is in-process (single API instance or sticky routing per upload); with several instances, move the
 * session/ack table to the database and use row locks. Physical overwrite of deleted ciphertext is not attempted (SSD/FS semantics);
 * erasure relies on deleting keys/envelopes (crypto-erase) plus deleting the object.
 */
import { randomBytes, createHash, randomUUID } from 'node:crypto'
import { mkdir, readFile, writeFile, rename, rm, readdir, open, stat } from 'node:fs/promises'
import { createWriteStream, createReadStream } from 'node:fs'
import { pipeline } from 'node:stream/promises'
import { Readable } from 'node:stream'
import { join } from 'node:path'
import { partCount, partLength, totalCiphertextSize, partsDigestRoot, isSha256Hex, type UploadStatus } from './protocol'

export class TransferError extends Error {
  readonly status: number
  readonly code: string
  constructor(status: number, code: string, message?: string) { super(message ?? code); this.name = 'TransferError'; this.status = status; this.code = code }
}

export interface UploadLimits {
  maxFileBytes: number            // max plaintext size per file
  maxActiveSessionsPerUser: number
  maxStoredBytesPerUser: number   // ciphertext bytes reserved by active sessions + completed objects
  sessionTtlMs: number
}
export const DEFAULT_LIMITS: UploadLimits = { maxFileBytes: 5 * 1024 ** 3, maxActiveSessionsPerUser: 5, maxStoredBytesPerUser: 20 * 1024 ** 3, sessionTtlMs: 24 * 3600_000 }

interface SessionMeta { id: string; userId: string; plaintextSize: number; ciphertextSize: number; parts: number; createdAt: number; expiresAt: number }
export interface ObjectMeta { id: string; userId: string; plaintextSize: number; ciphertextSize: number; partsRoot: string; createdAt: number }

const ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/ // UUID, same as the NestJS API
const PART_RE = /^(\d+)\.([0-9a-f]{64})$/

class KeyedMutex {
  private tails = new Map<string, Promise<void>>()
  async run<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.tails.get(key) ?? Promise.resolve()
    let release!: () => void
    const mine = new Promise<void>((r) => { release = r })
    const tail = prev.then(() => mine)
    this.tails.set(key, tail)
    await prev
    try { return await fn() } finally { release(); if (this.tails.get(key) === tail) this.tails.delete(key) }
  }
}

async function fsyncPath(p: string) { const fh = await open(p, 'r'); try { await fh.sync() } finally { await fh.close() } }
async function writeJsonAtomic(path: string, value: unknown) {
  const tmp = `${path}.${randomBytes(6).toString('hex')}.tmp`
  await writeFile(tmp, JSON.stringify(value), { mode: 0o600 })
  await fsyncPath(tmp); await rename(tmp, path)
}
const exists = (p: string) => stat(p).then(() => true, () => false)

export class UploadService {
  private readonly root: string
  private readonly limits: UploadLimits
  private readonly now: () => number
  private readonly mutex = new KeyedMutex()

  constructor(opts: { root: string; limits?: Partial<UploadLimits>; now?: () => number }) {
    this.root = opts.root; this.limits = { ...DEFAULT_LIMITS, ...opts.limits }; this.now = opts.now ?? Date.now
  }
  private sdir = (id: string) => join(this.root, 'sessions', id)
  private odir = () => join(this.root, 'objects')
  async init() { await mkdir(join(this.root, 'sessions'), { recursive: true, mode: 0o700 }); await mkdir(this.odir(), { recursive: true, mode: 0o700 }) }

  private checkId(id: string) { if (!ID_RE.test(id)) throw new TransferError(404, 'NOT_FOUND') }

  private async loadSession(userId: string, id: string): Promise<SessionMeta> {
    this.checkId(id)
    let meta: SessionMeta
    try { meta = JSON.parse(await readFile(join(this.sdir(id), 'meta.json'), 'utf8')) } catch { throw new TransferError(404, 'NOT_FOUND') }
    if (meta.userId !== userId) throw new TransferError(404, 'NOT_FOUND') // do not reveal existence
    if (this.now() >= meta.expiresAt) { await rm(this.sdir(id), { recursive: true, force: true }); throw new TransferError(410, 'EXPIRED') }
    return meta
  }
  private async readParts(id: string): Promise<Map<number, string>> {
    const m = new Map<number, string>()
    for (const name of await readdir(join(this.sdir(id), 'parts')).catch(() => [] as string[])) {
      const r = PART_RE.exec(name); if (r) m.set(Number(r[1]), r[2])
    }
    return m
  }
  private async loadObject(id: string): Promise<ObjectMeta | null> {
    if (!ID_RE.test(id)) return null
    try { return JSON.parse(await readFile(join(this.odir(), `${id}.json`), 'utf8')) } catch { return null }
  }

  private async usage(userId: string): Promise<{ sessions: number; bytes: number }> {
    let sessions = 0, bytes = 0
    for (const id of await readdir(join(this.root, 'sessions')).catch(() => [] as string[])) {
      try { const m: SessionMeta = JSON.parse(await readFile(join(this.sdir(id), 'meta.json'), 'utf8')); if (m.userId === userId && this.now() < m.expiresAt) { sessions++; bytes += m.ciphertextSize } } catch { /* ignore */ }
    }
    for (const f of await readdir(this.odir()).catch(() => [] as string[])) {
      if (!f.endsWith('.json')) continue
      try { const m: ObjectMeta = JSON.parse(await readFile(join(this.odir(), f), 'utf8')); if (m.userId === userId) bytes += m.ciphertextSize } catch { /* ignore */ }
    }
    return { sessions, bytes }
  }

  async create(userId: string, input: { plaintextSize: unknown }): Promise<UploadStatus> {
    const size = input.plaintextSize
    if (typeof size !== 'number' || !Number.isSafeInteger(size) || size < 0) throw new TransferError(400, 'INVALID_SIZE')
    if (size > this.limits.maxFileBytes) throw new TransferError(413, 'TOO_LARGE')
    const ct = totalCiphertextSize(size)
    // serialised per user so two simultaneous creates cannot both slip under a quota
    return this.mutex.run(`user:${userId}`, async () => {
      const u = await this.usage(userId)
      if (u.sessions >= this.limits.maxActiveSessionsPerUser) throw new TransferError(429, 'TOO_MANY_UPLOADS')
      if (u.bytes + ct > this.limits.maxStoredBytesPerUser) throw new TransferError(413, 'QUOTA_EXCEEDED')
      const id = randomUUID(), t = this.now()
      const meta: SessionMeta = { id, userId, plaintextSize: size, ciphertextSize: ct, parts: partCount(size), createdAt: t, expiresAt: t + this.limits.sessionTtlMs }
      await mkdir(join(this.sdir(id), 'parts'), { recursive: true, mode: 0o700 }); await mkdir(join(this.sdir(id), 'tmp'), { mode: 0o700 })
      await writeJsonAtomic(join(this.sdir(id), 'meta.json'), meta)
      return this.statusOf(meta, new Map())
    })
  }

  private statusOf(m: SessionMeta, parts: Map<number, string>): UploadStatus {
    let acked = 0; while (acked < m.parts && parts.has(acked)) acked++
    const partHashes: Record<string, string> = {}; for (const [k, v] of parts) partHashes[String(k)] = v
    return { state: 'open', uploadId: m.id, plaintextSize: m.plaintextSize, ciphertextSize: m.ciphertextSize, partCount: m.parts, ackedContiguous: acked, partHashes, expiresAt: m.expiresAt }
  }

  async status(userId: string, id: string): Promise<UploadStatus> {
    try { const m = await this.loadSession(userId, id); return this.statusOf(m, await this.readParts(id)) }
    catch (e) {
      if (e instanceof TransferError && e.code === 'NOT_FOUND') {
        const o = await this.loadObject(id)
        if (o && o.userId === userId) return { state: 'complete', uploadId: id, plaintextSize: o.plaintextSize, ciphertextSize: o.ciphertextSize, partCount: partCount(o.plaintextSize), ackedContiguous: partCount(o.plaintextSize), partHashes: {}, expiresAt: 0, partsRoot: o.partsRoot }
      }
      throw e
    }
  }

  /** Streams one part to disk. `body` is consumed with backpressure; at most one part length is ever written. */
  async putPart(userId: string, id: string, k: number, body: AsyncIterable<Uint8Array>, declaredSha256: string): Promise<{ duplicate: boolean }> {
    const m = await this.loadSession(userId, id)
    if (!Number.isInteger(k) || k < 0 || k >= m.parts) throw new TransferError(400, 'INVALID_PART_INDEX')
    if (!isSha256Hex(declaredSha256)) throw new TransferError(400, 'INVALID_DIGEST')
    const expected = partLength(k, m.plaintextSize)
    const tmp = join(this.sdir(id), 'tmp', `${k}.${randomBytes(8).toString('hex')}`)
    const hash = createHash('sha256'); let len = 0
    async function* counted() {
      for await (const chunk of body) {
        len += chunk.length
        if (len > expected) throw new TransferError(413, 'PART_TOO_LARGE')
        hash.update(chunk); yield chunk
      }
    }
    try {
      await pipeline(Readable.from(counted()), createWriteStream(tmp, { flags: 'wx', mode: 0o600 }))
      if (len !== expected) throw new TransferError(422, 'PART_SIZE_MISMATCH')
      const sha = hash.digest('hex')
      if (sha !== declaredSha256) throw new TransferError(422, 'PART_DIGEST_MISMATCH')
      await fsyncPath(tmp)
      return await this.mutex.run(id, async () => {
        await this.loadSession(userId, id) // still open (not aborted/expired/completed)?
        const existing = (await this.readParts(id)).get(k)
        if (existing !== undefined) {
          if (existing === sha) return { duplicate: true }
          throw new TransferError(409, 'PART_CONFLICT') // a stored part is immutable: never replaced with different bytes
        }
        const dir = join(this.sdir(id), 'parts')
        await rename(tmp, join(dir, `${k}.${sha}`)); await fsyncPath(dir)
        return { duplicate: false }
      })
    } finally { await rm(tmp, { force: true }) }
  }

  async complete(userId: string, id: string, input: { partsRoot: unknown }): Promise<ObjectMeta> {
    if (!isSha256Hex(input.partsRoot)) throw new TransferError(400, 'INVALID_DIGEST')
    this.checkId(id)
    return this.mutex.run(id, async () => {
      const done = await this.loadObject(id)
      if (done && done.userId === userId) { // idempotent retry after a lost response
        if (done.partsRoot === input.partsRoot) return done
        throw new TransferError(409, 'ROOT_CONFLICT')
      }
      const m = await this.loadSession(userId, id)
      const parts = await this.readParts(id)
      const hashes: string[] = []
      for (let k = 0; k < m.parts; k++) { const h = parts.get(k); if (!h) throw new TransferError(409, 'INCOMPLETE', `missing part ${k}`); hashes.push(h) }
      if ((await partsDigestRoot(hashes)) !== input.partsRoot) throw new TransferError(422, 'ROOT_MISMATCH')
      const tmp = join(this.odir(), `${id}.bin.tmp`)
      const dir = join(this.sdir(id), 'parts')
      async function* assemble() { for (let k = 0; k < m.parts; k++) yield* createReadStream(join(dir, `${k}.${hashes[k]}`)) }
      try {
        // ONE pipeline over all parts (bounded memory, no per-part listener accumulation on the destination)
        await pipeline(Readable.from(assemble()), createWriteStream(tmp, { flags: 'w', mode: 0o600 }))
        await fsyncPath(tmp)
        if ((await stat(tmp)).size !== m.ciphertextSize) throw new TransferError(500, 'ASSEMBLY_SIZE_MISMATCH')
        const meta: ObjectMeta = { id, userId, plaintextSize: m.plaintextSize, ciphertextSize: m.ciphertextSize, partsRoot: input.partsRoot, createdAt: this.now() }
        await rename(tmp, join(this.odir(), `${id}.bin`))
        await writeJsonAtomic(join(this.odir(), `${id}.json`), meta); await fsyncPath(this.odir())
        await rm(this.sdir(id), { recursive: true, force: true })
        return meta
      } catch (e) { await rm(tmp, { force: true }); throw e }
    })
  }

  async abort(userId: string, id: string): Promise<void> {
    await this.mutex.run(id, async () => { await this.loadSession(userId, id); await rm(this.sdir(id), { recursive: true, force: true }) })
  }

  /** Delete abandoned/expired sessions and stale temp files. Run from a scheduled job. */
  async cleanupExpired(): Promise<{ removedSessions: number }> {
    let removed = 0
    for (const id of await readdir(join(this.root, 'sessions')).catch(() => [] as string[])) {
      try {
        const m: SessionMeta = JSON.parse(await readFile(join(this.sdir(id), 'meta.json'), 'utf8'))
        if (this.now() >= m.expiresAt) { await mutexSafeRemove(this, id); removed++ }
      } catch { await rm(this.sdir(id), { recursive: true, force: true }); removed++ } // unreadable meta: half-created session
    }
    return { removedSessions: removed }
  }
  async removeSession(id: string) { await this.mutex.run(id, () => rm(this.sdir(id), { recursive: true, force: true })) }

  // ── objects ───────────────────────────────────────────────────────────────
  async getObject(id: string): Promise<ObjectMeta | null> { return this.loadObject(id) }
  openObjectRange(id: string, start: number, endInclusive: number): Readable {
    if (!ID_RE.test(id)) throw new TransferError(404, 'NOT_FOUND')
    return createReadStream(join(this.odir(), `${id}.bin`), { start, end: endInclusive })
  }
  /** Actual on-disk size, used to fail fast (500 OBJECT_CORRUPT) when storage no longer matches the recorded metadata. */
  async objectFileSize(id: string): Promise<number | null> { if (!ID_RE.test(id)) return null; return stat(join(this.odir(), `${id}.bin`)).then((x) => x.size, () => null) }
  async deleteObject(userId: string, id: string): Promise<void> {
    const o = await this.loadObject(id)
    if (!o || o.userId !== userId) throw new TransferError(404, 'NOT_FOUND')
    await rm(join(this.odir(), `${id}.json`), { force: true }); await rm(join(this.odir(), `${id}.bin`), { force: true })
  }
}
async function mutexSafeRemove(s: UploadService, id: string) { await s.removeSession(id) }
export { exists as _exists }
