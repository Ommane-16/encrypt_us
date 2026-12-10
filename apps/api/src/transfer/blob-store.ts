import { createReadStream, createWriteStream } from 'fs'
import { mkdir, rename, rm, stat, open, readdir } from 'fs/promises'
import { pipeline } from 'stream/promises'
import { Readable } from 'stream'
import { join, resolve, sep, isAbsolute } from 'path'
import { randomBytes } from 'crypto'

/**
 * Private ciphertext storage. Everything stored here is ciphertext; keys are opaque, server-generated and never
 * derived from user input. Nothing is ever served from this store directly: the API authorises every read.
 * `LocalBlobStore` targets a durable volume (shared between API instances when scaling out). An S3-compatible
 * implementation only has to satisfy this interface (multipart upload for `assemble`, ranged GET for `openRange`).
 */
export interface BlobStore {
  /** Streams `body` into a temporary object and returns its handle. The caller commits or discards it. */
  writeTemp(body: AsyncIterable<Uint8Array>): Promise<{ tempKey: string; discard(): Promise<void> }>
  commitPart(tempKey: string, uploadId: string, index: number, sha256: string): Promise<void>
  /** Concatenates parts 0..n-1 (in order) into one object; returns its key. Bounded memory. */
  assemble(uploadId: string, parts: Array<{ index: number; sha256: string }>, expectedSize: number): Promise<string>
  removeParts(uploadId: string): Promise<void>
  openRange(key: string, start: number, endInclusive: number): Readable
  size(key: string): Promise<number | null>
  remove(key: string): Promise<void>
}

const ID = /^[0-9a-f-]{36}$/
const HEX = /^[0-9a-f]{64}$/

async function fsyncPath(p: string) { const fh = await open(p, 'r'); try { await fh.sync() } finally { await fh.close() } }

export class LocalBlobStore implements BlobStore {
  readonly root: string
  /** Absolute directories (e.g. the pre-chunked-transfer media dir) from which legacy absolute keys may still be read. */
  private legacyRoots: string[]
  constructor(root: string, legacyRoots: string[] = []) { this.root = resolve(root); this.legacyRoots = legacyRoots.map((r) => resolve(r)) }

  async init() {
    for (const d of ['tmp', 'parts', 'objects']) await mkdir(join(this.root, d), { recursive: true, mode: 0o700 })
  }

  /** Keys are relative ("objects/<id>.bin") or, for legacy rows only, absolute paths inside a configured legacy root. */
  private resolveKey(key: string): string {
    if (isAbsolute(key)) {
      const p = resolve(key)
      if (!this.legacyRoots.some((r) => p.startsWith(r + sep))) throw new Error('storage key outside storage roots')
      return p
    }
    const p = resolve(this.root, key)
    if (!p.startsWith(this.root + sep)) throw new Error('storage key escapes root')
    return p
  }

  async writeTemp(body: AsyncIterable<Uint8Array>) {
    await this.init()
    const tempKey = `tmp/${randomBytes(16).toString('hex')}`
    const p = this.resolveKey(tempKey)
    const discard = async () => { await rm(p, { force: true }) }
    try {
      await pipeline(Readable.from(body), createWriteStream(p, { flags: 'wx', mode: 0o600 }))
      await fsyncPath(p)
    } catch (e) { await discard(); throw e }
    return { tempKey, discard }
  }

  async commitPart(tempKey: string, uploadId: string, index: number, sha256: string) {
    if (!ID.test(uploadId) || !HEX.test(sha256) || !Number.isInteger(index) || index < 0) throw new Error('invalid part key')
    const dir = this.resolveKey(`parts/${uploadId}`)
    await mkdir(dir, { recursive: true, mode: 0o700 })
    await rename(this.resolveKey(tempKey), join(dir, `${index}.${sha256}`))
    await fsyncPath(dir)
  }

  async assemble(uploadId: string, parts: Array<{ index: number; sha256: string }>, expectedSize: number) {
    if (!ID.test(uploadId)) throw new Error('invalid upload id')
    await this.init()
    const key = `objects/${uploadId}.bin`, final = this.resolveKey(key), tmp = `${final}.${randomBytes(4).toString('hex')}.tmp`
    const dir = this.resolveKey(`parts/${uploadId}`)
    async function* all() { for (const p of parts) yield* createReadStream(join(dir, `${p.index}.${p.sha256}`)) }
    try {
      await pipeline(Readable.from(all()), createWriteStream(tmp, { flags: 'w', mode: 0o600 }))
      await fsyncPath(tmp)
      if ((await stat(tmp)).size !== expectedSize) throw new Error('assembled size mismatch')
      await rename(tmp, final); await fsyncPath(join(this.root, 'objects'))
      return key
    } catch (e) { await rm(tmp, { force: true }); throw e }
  }

  async removeParts(uploadId: string) { if (ID.test(uploadId)) await rm(this.resolveKey(`parts/${uploadId}`), { recursive: true, force: true }) }
  openRange(key: string, start: number, endInclusive: number) { return createReadStream(this.resolveKey(key), { start, end: endInclusive }) }
  async size(key: string) { try { return (await stat(this.resolveKey(key))).size } catch { return null } }
  async remove(key: string) { await rm(this.resolveKey(key), { force: true }) }

  /** Delete temp files older than `maxAgeMs` (crashed uploads). */
  async sweepTemp(maxAgeMs: number) {
    let n = 0; const dir = this.resolveKey('tmp')
    for (const f of await readdir(dir).catch(() => [] as string[])) {
      const s = await stat(join(dir, f)).catch(() => null)
      if (s && Date.now() - s.mtimeMs > maxAgeMs) { await rm(join(dir, f), { force: true }); n++ }
    }
    return n
  }
}
