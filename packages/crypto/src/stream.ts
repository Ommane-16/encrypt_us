/**
 * Bounded-memory streaming encryption/decryption for the AES-256-GCM-CHUNKED-V1 wire format.
 *
 * The V1 layout (`8-byte nonce prefix || chunk_0 || ... || chunk_n`, 1 MiB plaintext chunks, nonce = prefix ‖ u32 counter,
 * AAD = `mediaId|index|isLast`) is already stream-friendly, so NO format change is needed: output of these streams is
 * byte-compatible with `encryptFile`/`decryptFile` in both directions.
 *
 * Memory: at most CHUNK_SIZE + one input piece + one in-flight chunk is held, independent of file size.
 *
 * Security properties (all covered by test/stream.test.ts):
 *  - A chunk's plaintext is released ONLY after its GCM tag verifies, bound to (mediaId, index, isLast).
 *  - Truncation is detected: the final chunk is authenticated with isLast=1, so dropping chunks (even at a boundary)
 *    makes the new last chunk fail to verify. Because this is a stream, EARLIER chunks have already been released to the
 *    consumer by then: a consumer MUST treat any stream error as "file invalid" and discard everything it produced
 *    (never render/keep a partial file). Chunks are individually authentic and correctly positioned, never forged.
 *  - Nonces: (FEK, prefix) are fresh per file; the counter never repeats within a file. Resumable uploads re-seal chunks
 *    with the SAME (FEK, prefix, index); that is only safe if the plaintext is byte-identical, so a ledger of plaintext
 *    digests (`knownPlaintextDigests` / `onChunkSealed`) is enforced and a mismatch aborts with NONCE_REUSE_RISK.
 */
import { CHUNK_SIZE, TAG_SIZE, NONCE_PREFIX_SIZE, MAX_CHUNKS, chunkIv, chunkAad, sha256Hex } from './index'

const subtle = globalThis.crypto.subtle
const bs = (u: Uint8Array) => u as unknown as BufferSource
// NOTE: no top-level use of ./index bindings (index re-exports this module; a cycle would hit the TDZ).
const step = () => CHUNK_SIZE + TAG_SIZE // ciphertext bytes of every non-final chunk

export type StreamErrorCode = 'INVALID_OPTIONS' | 'INVALID_INPUT' | 'TRUNCATED' | 'AUTH_FAILED' | 'TOO_LARGE' | 'NONCE_REUSE_RISK' | 'LEDGER_TAMPERED' | 'LEDGER_BEHIND' | 'LEDGER_STORE_FAILED'
export class StreamCryptoError extends Error {
  readonly code: StreamErrorCode
  constructor(code: StreamErrorCode, message?: string) {
    super(message ?? code)
    this.name = 'StreamCryptoError'
    this.code = code
  }
}

/** Ledger entry value: SHA-256 hex of the chunk plaintext + ':' + (isLast ? 1 : 0). isLast is included because
 *  sealing the same plaintext under the same nonce with a different AAD also leaks the GCM authentication key. */
export const ledgerValue = (plaintextSha256: string, isLast: boolean) => `${plaintextSha256}:${isLast ? 1 : 0}`

export interface SealedChunkInfo {
  index: number
  isLast: boolean
  plaintextSha256: string
  ciphertextSha256: string
  ledger: string
}

export interface EncryptStreamOptions {
  /** Required when startIndex > 0 (resume); otherwise generated randomly. Must be the prefix used for chunks 0..startIndex-1. */
  noncePrefix?: Uint8Array
  /** First chunk index to produce. >0 means "resume": the input must start at plaintext offset startIndex*CHUNK_SIZE and
   *  the 8-byte prefix is NOT emitted (it was part of the first upload). */
  startIndex?: number
  /** Digests recorded by an earlier attempt (index -> ledgerValue). Re-sealing a chunk whose plaintext differs throws NONCE_REUSE_RISK. */
  knownPlaintextDigests?: ReadonlyMap<number, string>
  /** Called after each chunk is sealed; persist `ledger` so a later resume can be checked. */
  onChunkSealed?: (info: SealedChunkInfo) => void | Promise<void>
}

export interface DecryptStreamOptions {
  /** Required when startIndex > 0 (the stream then begins at chunk `startIndex`, with no prefix). */
  noncePrefix?: Uint8Array
  startIndex?: number
}

/** Low-level per-chunk AEAD with the V1 nonce/AAD rules. Random access: usable for resume and range reads. */
export class ChunkCipher {
  private readonly key: CryptoKey
  private readonly base: Uint8Array
  private readonly mediaId: string
  private constructor(key: CryptoKey, base: Uint8Array, mediaId: string) { this.key = key; this.base = base; this.mediaId = mediaId }

  static async create(fek: Uint8Array, mediaId: string, noncePrefix: Uint8Array, usage: 'encrypt' | 'decrypt'): Promise<ChunkCipher> {
    if (!(fek instanceof Uint8Array) || fek.length !== 32) throw new StreamCryptoError('INVALID_OPTIONS', 'FEK must be 32 bytes')
    if (!(noncePrefix instanceof Uint8Array) || noncePrefix.length !== NONCE_PREFIX_SIZE) throw new StreamCryptoError('INVALID_OPTIONS', 'nonce prefix must be 8 bytes')
    if (!mediaId) throw new StreamCryptoError('INVALID_OPTIONS', 'mediaId required')
    const base = new Uint8Array(12); base.set(noncePrefix)
    return new ChunkCipher(await subtle.importKey('raw', bs(fek), 'AES-GCM', false, [usage]), base, mediaId)
  }

  private check(index: number) {
    if (!Number.isInteger(index) || index < 0 || index >= MAX_CHUNKS) throw new StreamCryptoError('TOO_LARGE', 'chunk index out of range')
  }

  async seal(index: number, plaintext: Uint8Array, isLast: boolean): Promise<Uint8Array> {
    this.check(index)
    if (plaintext.length > CHUNK_SIZE || (!isLast && plaintext.length !== CHUNK_SIZE)) throw new StreamCryptoError('INVALID_INPUT', 'bad chunk length')
    return new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: bs(chunkIv(this.base, index)), additionalData: bs(chunkAad(this.mediaId, index, isLast)) }, this.key, bs(plaintext)))
  }

  async open(index: number, ciphertext: Uint8Array, isLast: boolean): Promise<Uint8Array> {
    this.check(index)
    if (ciphertext.length < TAG_SIZE || ciphertext.length > step() || (!isLast && ciphertext.length !== step())) throw new StreamCryptoError('AUTH_FAILED', 'bad chunk length')
    try {
      return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: bs(chunkIv(this.base, index)), additionalData: bs(chunkAad(this.mediaId, index, isLast)) }, this.key, bs(ciphertext)))
    } catch {
      throw new StreamCryptoError('AUTH_FAILED', `chunk ${index} failed authentication`)
    }
  }
}

/** FIFO byte buffer; `take` copies exactly n bytes (so retained memory never exceeds what is queued).
 *  Uses a head index (not Array.shift) so many tiny pieces stay O(total bytes), not O(pieces^2). */
class ByteQueue {
  private parts: Uint8Array[] = []
  private head = 0
  length = 0
  push(u: Uint8Array) {
    if (!(u instanceof Uint8Array)) throw new StreamCryptoError('INVALID_INPUT', 'stream pieces must be Uint8Array')
    if (u.length) { this.parts.push(u); this.length += u.length }
  }
  take(n: number): Uint8Array {
    const out = new Uint8Array(n); let o = 0
    while (o < n) {
      const p = this.parts[this.head], need = n - o
      if (p.length <= need) { out.set(p, o); o += p.length; this.parts[this.head++] = EMPTY }
      else { out.set(p.subarray(0, need), o); this.parts[this.head] = p.subarray(need); o = n }
    }
    this.length -= n
    if (this.head > 1024 && this.head * 2 > this.parts.length) { this.parts = this.parts.slice(this.head); this.head = 0 }
    return out
  }
}
const EMPTY = new Uint8Array(0)

function checkStart(startIndex: number | undefined, prefix: Uint8Array | undefined): number {
  const s = startIndex ?? 0
  if (!Number.isInteger(s) || s < 0 || s >= MAX_CHUNKS) throw new StreamCryptoError('INVALID_OPTIONS', 'invalid startIndex')
  if (s > 0 && !prefix) throw new StreamCryptoError('INVALID_OPTIONS', 'noncePrefix is required when startIndex > 0')
  return s
}

/** plaintext bytes -> V1 ciphertext bytes. Holds at most ~2 chunks regardless of input size. */
export function createEncryptStream(fek: Uint8Array, mediaId: string, opts: EncryptStreamOptions = {}): TransformStream<Uint8Array, Uint8Array> {
  const startIndex = checkStart(opts.startIndex, opts.noncePrefix)
  const prefix = opts.noncePrefix ? opts.noncePrefix.slice() : globalThis.crypto.getRandomValues(new Uint8Array(NONCE_PREFIX_SIZE))
  const q = new ByteQueue()
  let cipher: ChunkCipher, index = startIndex

  const seal = async (controller: TransformStreamDefaultController<Uint8Array>, bytes: Uint8Array, last: boolean) => {
    if (index >= MAX_CHUNKS) throw new StreamCryptoError('TOO_LARGE', 'file too large')
    const needDigest = !!opts.knownPlaintextDigests || !!opts.onChunkSealed
    const pHash = needDigest ? await sha256Hex(bytes) : ''
    if (opts.knownPlaintextDigests) {
      const known = opts.knownPlaintextDigests.get(index)
      if (known !== undefined && known !== ledgerValue(pHash, last)) {
        throw new StreamCryptoError('NONCE_REUSE_RISK', `chunk ${index} differs from a previously sealed version; refusing to reuse its nonce`)
      }
    }
    const ct = await cipher.seal(index, bytes, last)
    if (opts.onChunkSealed) {
      await opts.onChunkSealed({ index, isLast: last, plaintextSha256: pHash, ciphertextSha256: await sha256Hex(ct), ledger: ledgerValue(pHash, last) })
    }
    controller.enqueue(ct)
    index++
  }

  return new TransformStream<Uint8Array, Uint8Array>({
    async start(controller) {
      cipher = await ChunkCipher.create(fek, mediaId, prefix, 'encrypt')
      if (startIndex === 0) controller.enqueue(prefix.slice())
    },
    async transform(piece, controller) {
      q.push(piece)
      // Only seal a chunk as non-final once at least one MORE byte is queued, so the final chunk is always known at flush.
      while (q.length > CHUNK_SIZE) await seal(controller, q.take(CHUNK_SIZE), false)
    },
    async flush(controller) {
      await seal(controller, q.take(q.length), true) // 0..CHUNK_SIZE bytes; an empty file yields one empty final chunk
    },
  })
}

/** V1 ciphertext bytes -> plaintext bytes. Emits a chunk only after it authenticates. Errors the stream on any violation. */
export function createDecryptStream(fek: Uint8Array, mediaId: string, opts: DecryptStreamOptions = {}): TransformStream<Uint8Array, Uint8Array> {
  const startIndex = checkStart(opts.startIndex, opts.noncePrefix)
  const q = new ByteQueue()
  let cipher: ChunkCipher | undefined, index = startIndex

  const ensureCipher = async (): Promise<boolean> => {
    if (cipher) return true
    if (startIndex > 0) { cipher = await ChunkCipher.create(fek, mediaId, opts.noncePrefix!, 'decrypt'); return true }
    if (q.length < NONCE_PREFIX_SIZE) return false
    cipher = await ChunkCipher.create(fek, mediaId, q.take(NONCE_PREFIX_SIZE), 'decrypt')
    return true
  }

  return new TransformStream<Uint8Array, Uint8Array>({
    async transform(piece, controller) {
      q.push(piece)
      if (!(await ensureCipher())) return
      while (q.length > step()) { // more data follows => this chunk is not the last one
        controller.enqueue(await cipher!.open(index, q.take(step()), false))
        index++
      }
    },
    async flush(controller) {
      if (!(await ensureCipher())) throw new StreamCryptoError('TRUNCATED', 'ciphertext too short')
      if (q.length < TAG_SIZE) throw new StreamCryptoError('TRUNCATED', 'missing final chunk')
      controller.enqueue(await cipher!.open(index, q.take(q.length), true))
    },
  })
}

// ── Offsets for range requests / resumable transfer ────────────────────────────────────────────────────────────────
export const chunkCount = (plaintextLength: number) => Math.max(1, Math.ceil(plaintextLength / CHUNK_SIZE))
/** Byte offset in the stored ciphertext where chunk `index` begins (the 8-byte prefix comes first). */
export const ciphertextOffsetOfChunk = (index: number) => NONCE_PREFIX_SIZE + index * step()
export const plaintextOffsetOfChunk = (index: number) => index * CHUNK_SIZE
/** Index of the chunk containing ciphertext byte `offset` (offset >= 8). */
export const chunkIndexAtCiphertextOffset = (offset: number) => Math.floor((offset - NONCE_PREFIX_SIZE) / step())

/** Convenience for browsers/Node: encrypt a Blob/File or any byte ReadableStream without materialising it. */
export function encryptReadable(source: ReadableStream<Uint8Array>, fek: Uint8Array, mediaId: string, opts?: EncryptStreamOptions): ReadableStream<Uint8Array> {
  return source.pipeThrough(createEncryptStream(fek, mediaId, opts))
}
export function decryptReadable(source: ReadableStream<Uint8Array>, fek: Uint8Array, mediaId: string, opts?: DecryptStreamOptions): ReadableStream<Uint8Array> {
  return source.pipeThrough(createDecryptStream(fek, mediaId, opts))
}
