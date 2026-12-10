/**
 * Browser-compatible client: bounded-memory resumable upload and verified streaming download. Uses only fetch, Web Streams and
 * @encryptus/crypto. Memory held: one 1 MiB part (+ the stream's internal queue), independent of file size.
 *
 * Upload: Blob.stream() -> createEncryptStream (via beginResumableEncryption, MANDATORY durable ledger) -> one PUT per part.
 * Download: ranged GET -> createDecryptStream -> sink. The sink is only `commit()`ted after the final chunk authenticates;
 * on ANY failure/cancel the sink is `abort()`ed so partial plaintext is never presented as a complete, verified file.
 */
import {
  beginResumableEncryption, createDecryptStream, ledgerValue, ciphertextOffsetOfChunk, sha256Hex, StreamCryptoError, NONCE_PREFIX_SIZE, TAG_SIZE, CHUNK_SIZE,
  type LedgerStore,
} from '@encryptus/crypto'
import { partCount, partLength, partsDigestRoot, totalCiphertextSize, type UploadStatus } from './protocol'

export class TransferClientError extends Error {
  readonly code: string
  readonly status?: number
  constructor(code: string, message?: string, status?: number) { super(message ?? code); this.name = 'TransferClientError'; this.code = code; this.status = status }
}

interface Common {
  baseUrl: string
  fetch?: typeof fetch
  /** Extra init per request, e.g. { credentials: 'include', headers: { 'x-csrf-token': ... } }. Never put tokens in localStorage. */
  requestInit?: () => RequestInit
  /** Path prefix of the upload endpoints relative to baseUrl (default '/uploads'; the NestJS API uses '/transfer/uploads'). */
  uploadsPath?: string
  signal?: AbortSignal
  retry?: { attempts?: number; baseDelayMs?: number }
}
export interface UploadOptions extends Common {
  fek: Uint8Array
  mediaId: string
  /** MANDATORY durable ledger (use IndexedDbLedgerStore in browsers). `clear` is called after a verified completion. */
  ledger: LedgerStore & { clear?(): Promise<void> }
  /** Existing upload session to resume (persist the id from onSession, e.g. next to the ledger). */
  sessionId?: string
  onSession?(id: string): void | Promise<void>
  onProgress?(p: { sentBytes: number; totalBytes: number; partsDone: number; partCount: number }): void
}
export interface UploadResult { objectId: string; partsRoot: string; ciphertextSize: number; resumedFromPart: number }

const up = (o: Common) => o.uploadsPath ?? '/uploads'
const sleep = (ms: number, signal?: AbortSignal) => new Promise<void>((res, rej) => {
  const t = setTimeout(res, ms); signal?.addEventListener('abort', () => { clearTimeout(t); rej(new TransferClientError('ABORTED')) }, { once: true })
})
const aborted = (s?: AbortSignal) => { if (s?.aborted) throw new TransferClientError('ABORTED') }
const concat = (a: Uint8Array, b: Uint8Array) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o }

async function request(o: Common, path: string, init: RequestInit, opts: { retryStatuses?: boolean } = { retryStatuses: true }): Promise<Response> {
  const f = o.fetch ?? fetch, attempts = o.retry?.attempts ?? 5, base = o.retry?.baseDelayMs ?? 200
  let last: unknown
  for (let i = 0; i < attempts; i++) {
    aborted(o.signal)
    try {
      const extra = o.requestInit?.() ?? {}
      const res = await f(o.baseUrl + path, { ...extra, ...init, headers: { ...(extra.headers as Record<string, string> | undefined), ...(init.headers as Record<string, string> | undefined) }, signal: o.signal })
      if (opts.retryStatuses && (res.status >= 500 || res.status === 429)) { last = new TransferClientError('SERVER_BUSY', `HTTP ${res.status}`, res.status); await res.arrayBuffer().catch(() => {}) }
      else return res
    } catch (e) { if (o.signal?.aborted) throw new TransferClientError('ABORTED'); last = e }
    await sleep(base * 2 ** i, o.signal)
  }
  throw new TransferClientError('NETWORK', `request failed after ${attempts} attempts: ${(last as Error)?.message ?? last}`)
}
/** Stable error code of a failed response: the server's JSON `code` when present, else a status-derived one. */
async function errorCode(res: Response): Promise<string> {
  const fallback = res.status === 404 ? 'NOT_FOUND' : res.status === 412 ? 'OBJECT_CHANGED' : `HTTP_${res.status}`
  try { const j: any = await res.json(); return typeof j?.code === 'string' ? j.code : fallback } catch { return fallback }
}
async function jsonOrThrow<T>(res: Response, okStatuses: number[]): Promise<T> {
  if (okStatuses.includes(res.status)) return (await res.json()) as T
  let code = `HTTP_${res.status}`; try { code = (await res.json()).code ?? code } catch { /* ignore */ }
  throw new TransferClientError(code, `server rejected request: ${code}`, res.status)
}

export async function uploadBlob(blob: Blob, o: UploadOptions): Promise<UploadResult> {
  if (!o.ledger) throw new TransferClientError('LEDGER_REQUIRED', 'a durable resume ledger is mandatory')
  const size = blob.size, n = partCount(size)

  // 1. session (resume or create)
  let status: UploadStatus | undefined
  if (o.sessionId) {
    const r = await request(o, `${up(o)}/${o.sessionId}`, { method: 'GET' })
    if (r.status === 404 || r.status === 410) status = undefined // gone/expired: start a fresh session; the ledger still guards nonce reuse
    else status = await jsonOrThrow<UploadStatus>(r, [200])
  }
  if (status?.state === 'complete') return { objectId: status.uploadId, partsRoot: status.partsRoot!, ciphertextSize: status.ciphertextSize, resumedFromPart: n }
  if (status && (status.plaintextSize !== size)) throw new TransferClientError('SOURCE_CHANGED', 'file size differs from the upload session')
  if (!status) {
    status = await jsonOrThrow<UploadStatus>(await request(o, up(o), { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ plaintextSize: size }) }), [201])
    await o.onSession?.(status.uploadId)
  }
  const id = status.uploadId, acked = status.ackedContiguous

  // 2. cross-check parts the server claims to hold against our own authenticated ledger (chunk k>=1 == part k)
  const records = await o.ledger.readAll()
  for (const r of records) if (r.kind === 'chunk' && r.index >= 1 && r.index < acked && status.partHashes[String(r.index)] !== r.ciphertextSha256) {
    throw new TransferClientError('SERVER_PART_MISMATCH', `server part ${r.index} does not match the local ledger`)
  }

  // 2b. the already-acknowledged prefix must still match the source: otherwise the recipient would receive a hybrid of old and new bytes.
  //     The authenticated ledger holds a plaintext digest for every chunk it sealed.
  const byIndex = new Map<number, string>()
  for (const r of records) if (r.kind === 'chunk') byIndex.set(r.index, r.ledger)
  for (let i = 0; i < acked; i++) {
    aborted(o.signal)
    const want = byIndex.get(i)
    if (!want) throw new TransferClientError('LEDGER_BEHIND', `server holds part ${i} but the local ledger has no record of it; refusing to resume`)
    const buf = new Uint8Array(await blob.slice(i * CHUNK_SIZE, Math.min(size, (i + 1) * CHUNK_SIZE)).arrayBuffer())
    if (want !== ledgerValue(await sha256Hex(buf), i === n - 1)) throw new TransferClientError('SOURCE_CHANGED', `the file changed since part ${i} was uploaded; discard this upload and start over`)
  }

  // 3. mandatory-ledger encryption, starting at the first part the server does not have
  const hashes: string[] = new Array(n)
  for (let k = 0; k < acked; k++) hashes[k] = status.partHashes[String(k)]
  let sent = Math.min(acked * (CHUNK_SIZE + TAG_SIZE), size), k = acked
  if (acked < n) {
    const begin = await beginResumableEncryption(o.fek, o.mediaId, o.ledger, { serverAckedChunks: acked })
    const reader = blob.slice(begin.startIndex * CHUNK_SIZE).stream().pipeThrough(begin.stream).getReader()
    let prefix: Uint8Array | null = null
    const cancel = () => reader.cancel().catch(() => {})
    o.signal?.addEventListener('abort', cancel, { once: true })
    try {
      if (acked === 0) { const first = await reader.read(); if (first.done || first.value.length !== NONCE_PREFIX_SIZE) throw new TransferClientError('PROTOCOL', 'missing nonce prefix'); prefix = first.value }
      for (;;) {
        aborted(o.signal)
        const { done, value } = await reader.read()
        if (done) break
        if (k >= n) throw new TransferClientError('SOURCE_CHANGED', 'source produced more data than the session expects')
        const body = prefix ? concat(prefix, value) : value; prefix = null
        if (body.length !== partLength(k, size)) throw new TransferClientError('PROTOCOL', `part ${k} has unexpected length`)
        const sha = await sha256Hex(body)
        const res = await request(o, `${up(o)}/${id}/parts/${k}`, { method: 'PUT', headers: { 'content-type': 'application/octet-stream', 'x-part-sha256': sha }, body: body as unknown as BodyInit })
        await jsonOrThrow(res, [200])
        hashes[k] = sha; k++; sent += value.length
        o.onProgress?.({ sentBytes: Math.min(sent, size), totalBytes: size, partsDone: k, partCount: n })
      }
    } catch (e) { await cancel(); throw e }
    finally { o.signal?.removeEventListener('abort', cancel) }
  }
  if (k !== n) throw new TransferClientError('SOURCE_CHANGED', 'source ended before all parts were produced')

  // 4. complete, bound to the digest root of every part
  const partsRoot = await partsDigestRoot(hashes)
  const meta = await jsonOrThrow<{ id: string; ciphertextSize: number; partsRoot: string }>(
    await request(o, `${up(o)}/${id}/complete`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ partsRoot }) }), [200])
  await o.ledger.clear?.()
  return { objectId: meta.id, partsRoot: meta.partsRoot, ciphertextSize: meta.ciphertextSize, resumedFromPart: acked }
}

/** Abandon an upload: delete the server session and the local ledger. (Plain abort of a transfer keeps both so it can resume.) */
export async function discardUpload(o: Pick<UploadOptions, 'ledger' | 'sessionId'> & Common): Promise<void> {
  if (o.sessionId) await request(o, `${up(o)}/${o.sessionId}`, { method: 'DELETE' }).then((r) => r.arrayBuffer()).catch(() => {})
  await o.ledger.clear?.()
}

// ── download ─────────────────────────────────────────────────────────────────────────────────────────────────────────
export interface DownloadSink {
  write(chunk: Uint8Array): Promise<void>
  /** Called ONLY after every chunk, including the authenticated final one, verified. */
  commit(): Promise<void>
  /** Called on any failure or cancellation: discard everything written so far. */
  abort(reason?: unknown): Promise<void>
}
export interface DownloadOptions extends Common {
  objectId: string; fek: Uint8Array; mediaId: string; sink: DownloadSink
  /** Full path (with any query string) of the ranged object endpoint. Default `/objects/<objectId>`. */
  objectPath?: string
  /** Plaintext size and the digest root that the SENDER SIGNED. When both are given, the raw ciphertext is hashed part by part
   *  while streaming and the sink is only committed if the root matches (mismatch => INTEGRITY_FAILED, sink aborted). */
  plaintextSize?: number
  expectPartsRoot?: string
  onProgress?(p: { plaintextBytes: number; chunks: number }): void
}

/** In-memory sink for small files / previews. `blob` exists only after commit. */
export class BlobSink implements DownloadSink {
  private parts: Uint8Array[] = []
  blob?: Blob
  async write(c: Uint8Array) { this.parts.push(c.slice()) }
  async commit() { this.blob = new Blob(this.parts as unknown as BlobPart[]); this.parts = [] }
  async abort() { this.parts = []; this.blob = undefined }
}

export async function downloadAndDecrypt(o: DownloadOptions): Promise<{ plaintextBytes: number; chunks: number; verified: true }> {
  const url = o.objectPath ?? `/objects/${o.objectId}`
  const verifyRoot = o.expectPartsRoot !== undefined && o.plaintextSize !== undefined
  const nParts = verifyRoot ? partCount(o.plaintextSize!) : 0
  const partHashes: string[] = new Array(nParts)
  try {
    // prefix + total size + ETag
    const head = await request(o, url, { method: 'GET', headers: { range: `bytes=0-${NONCE_PREFIX_SIZE - 1}` } })
    if (head.status !== 206) throw new TransferClientError(await errorCode(head), 'cannot open object', head.status)
    const noncePrefix = new Uint8Array(await head.arrayBuffer()), etag = head.headers.get('etag') ?? ''
    const total = Number(/\/(\d+)$/.exec(head.headers.get('content-range') ?? '')?.[1])
    if (noncePrefix.length !== NONCE_PREFIX_SIZE || !Number.isSafeInteger(total) || total < NONCE_PREFIX_SIZE + TAG_SIZE) throw new TransferClientError('PROTOCOL', 'invalid object header')

    if (verifyRoot && total !== totalCiphertextSize(o.plaintextSize!)) throw new TransferClientError('INTEGRITY_FAILED', 'object size does not match the signed file size')
    let chunk = 0, bytes = 0, stalls = 0; const maxStalls = o.retry?.attempts ?? 5
    for (;;) {
      aborted(o.signal)
      // chunk 0 is read from byte 0 so the stream carries the nonce prefix itself; later chunks resume at their own offset
      const offset = chunk === 0 ? 0 : ciphertextOffsetOfChunk(chunk)
      if (offset >= total) throw new TransferClientError('TRUNCATED', 'object ended before the final chunk')
      const res = await request(o, url, { method: 'GET', headers: { range: `bytes=${offset}-`, 'if-match': etag } })
      if (res.status !== 206 || !res.body) throw new TransferClientError(await errorCode(res), 'ranged download failed', res.status)
      let received = 0, ended = false
      const counter = new TransformStream<Uint8Array, Uint8Array>({ transform(c, ctl) { received += c.length; ctl.enqueue(c) }, flush() { ended = true } })
      // Raw-ciphertext part hasher (a restart always begins on a part boundary, because part k carries exactly encryption chunk k).
      let pIdx = chunk, held: Uint8Array[] = [], heldLen = 0
      const need = () => (pIdx < nParts ? partLength(pIdx, o.plaintextSize!) : Infinity)
      const hasher = new TransformStream<Uint8Array, Uint8Array>({
        async transform(c, ctl) {
          ctl.enqueue(c)
          if (!verifyRoot) return
          let rest = c
          while (rest.length && pIdx < nParts) {
            const take = Math.min(rest.length, need() - heldLen)
            held.push(rest.subarray(0, take)); heldLen += take; rest = rest.subarray(take)
            if (heldLen === need()) {
              const part = new Uint8Array(heldLen); let at = 0; for (const h of held) { part.set(h, at); at += h.length }
              partHashes[pIdx] = await sha256Hex(part); pIdx++; held = []; heldLen = 0
            }
          }
        },
      })
      const reader = res.body.pipeThrough(counter).pipeThrough(hasher).pipeThrough(createDecryptStream(o.fek, o.mediaId, { noncePrefix, startIndex: chunk })).getReader()
      const onAbort = () => reader.cancel().catch(() => {}); o.signal?.addEventListener('abort', onAbort, { once: true })
      try {
        for (;;) {
          const { done, value } = await reader.read()
          if (done) {
            if (verifyRoot) {
              let root = ''
              try { root = await partsDigestRoot(partHashes) } catch { /* a missing part hash leaves root empty */ }
              if (root !== o.expectPartsRoot) throw new TransferClientError('INTEGRITY_FAILED', 'ciphertext does not match the digest the sender signed')
            }
            await o.sink.commit(); return { plaintextBytes: bytes, chunks: chunk, verified: true } }
          await o.sink.write(value); bytes += value.length; chunk++; stalls = 0
          o.onProgress?.({ plaintextBytes: bytes, chunks: chunk })
        }
      } catch (e) {
        if (o.signal?.aborted) throw new TransferClientError('ABORTED')
        if (e instanceof TransferClientError) throw e
        // Only a body that ENDED short can be a cut connection (e.g. a proxy closing cleanly). An authentication failure on a chunk that is
        // followed by more data, or one with every byte present, is tampering/wrong key and is fatal, never retried.
        const shortBody = ended && received < total - offset
        if (e instanceof StreamCryptoError && !shortBody) throw e
        if (++stalls > maxStalls) throw new TransferClientError('NETWORK', 'download kept failing; resume later', undefined)
        await sleep((o.retry?.baseDelayMs ?? 200) * 2 ** (stalls - 1), o.signal) // resume at the next unverified chunk
      } finally { o.signal?.removeEventListener('abort', onAbort) }
    }
  } catch (e) { await o.sink.abort(e).catch(() => {}); throw e }
}
