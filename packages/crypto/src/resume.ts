/**
 * Mandatory, authenticated, durable resume ledger for streaming encryption (V7).
 *
 * Why: resuming an upload re-seals chunks under the SAME (FEK, noncePrefix, index). That is only safe if the plaintext (and
 * final-flag) is byte-identical to what was sealed before; otherwise GCM nonce reuse leaks plaintext XOR and the GHASH key.
 * `createEncryptStream`'s `knownPlaintextDigests` is optional, so a caller could forget it. THIS module makes it impossible:
 * the only way to get a resumable encrypt stream is `beginResumableEncryption`, which
 *   1. requires a LedgerStore,
 *   2. persists (awaits) a ledger record for every chunk BEFORE its ciphertext is released to the transport,
 *   3. authenticates every record with an HMAC chain keyed from the FEK (HKDF), so a damaged/edited/reordered/deleted record
 *      is detected rather than trusted,
 *   4. refuses to resume if the ledger is shorter than what the server acknowledged (a rolled-back ledger would hide
 *      previously sealed chunks).
 * Limits: an attacker who can write the local ledger store AND roll it back consistently to a shorter valid prefix is
 * detected only via the server-ack cross-check; local-store compromise is out of scope (the FEK is local anyway).
 * NOTE: no top-level use of ./index bindings (cycle).
 */
import { createEncryptStream, StreamCryptoError, type SealedChunkInfo } from './stream'
import { b64, unb64 } from './index'

const subtle = globalThis.crypto.subtle
const bs = (u: Uint8Array) => u as unknown as BufferSource
const te = new TextEncoder()

export type LedgerRecord =
  | { kind: 'header'; v: 1; mediaId: string; noncePrefix: string; mac: string }
  | { kind: 'chunk'; index: number; ledger: string; ciphertextSha256: string; mac: string }

export interface LedgerStore {
  /** All records in append order. Must be durable (e.g. IndexedDB transaction committed) once `append` resolves. */
  readAll(): Promise<LedgerRecord[]>
  append(record: LedgerRecord): Promise<void>
}

/** Reference in-memory store (tests / non-persistent use). Production web code must supply a durable IndexedDB store. */
export class MemoryLedgerStore implements LedgerStore {
  records: LedgerRecord[] = []
  async readAll() { return this.records.map((r) => ({ ...r })) }
  async append(r: LedgerRecord) { this.records.push({ ...r }) }
}

async function macKey(fek: Uint8Array): Promise<CryptoKey> {
  const ikm = await subtle.importKey('raw', bs(fek), 'HKDF', false, ['deriveBits'])
  const bits = await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: te.encode('encryptus-resume-ledger-v1') }, ikm, 256)
  return subtle.importKey('raw', bits, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify'])
}
const macOf = async (k: CryptoKey, ...fields: (string | number)[]) =>
  b64(new Uint8Array(await subtle.sign('HMAC', k, bs(te.encode(fields.map((f) => `${String(f).length}:${f}`).join('|'))))))
const headerMac = (k: CryptoKey, mediaId: string, prefix: string) => macOf(k, 'hdr', mediaId, prefix)
const chunkMac = (k: CryptoKey, prev: string, index: number, ledger: string, ct: string) => macOf(k, 'chunk', prev, index, ledger, ct)

/** Verifies header + contiguous, correctly chained records. Returns the parsed ledger or throws LEDGER_TAMPERED. */
async function verifyLedger(k: CryptoKey, mediaId: string, records: LedgerRecord[]) {
  const bad = (m: string) => new StreamCryptoError('LEDGER_TAMPERED', m)
  const h = records[0]
  if (!h || h.kind !== 'header' || h.v !== 1 || h.mediaId !== mediaId) throw bad('missing or foreign ledger header')
  if (h.mac !== (await headerMac(k, h.mediaId, h.noncePrefix))) throw bad('ledger header failed authentication')
  const noncePrefix = unb64(h.noncePrefix)
  let prev = h.mac; const entries = new Map<number, string>()
  for (let i = 1; i < records.length; i++) {
    const r = records[i]
    if (r.kind !== 'chunk' || r.index !== i - 1) throw bad(`ledger record ${i} out of order or duplicated`)
    if (r.mac !== (await chunkMac(k, prev, r.index, r.ledger, r.ciphertextSha256))) throw bad(`ledger record ${r.index} failed authentication`)
    entries.set(r.index, r.ledger); prev = r.mac
  }
  return { noncePrefix, entries, lastMac: prev, count: records.length - 1 }
}

export interface ResumableEncryption {
  stream: TransformStream<Uint8Array, Uint8Array>
  /** Feed plaintext starting at byte offset startIndex * CHUNK_SIZE. */
  startIndex: number
  noncePrefix: Uint8Array
  resumed: boolean
}

/**
 * @param serverAckedChunks number of leading chunks the server has durably acknowledged (0 for a new upload).
 * New upload ⇒ store must be empty (else it is treated as a resume of the stored ledger).
 */
export async function beginResumableEncryption(
  fek: Uint8Array, mediaId: string, store: LedgerStore, opts: { serverAckedChunks?: number } = {},
): Promise<ResumableEncryption> {
  if (!store) throw new StreamCryptoError('INVALID_OPTIONS', 'a ledger store is mandatory')
  const acked = opts.serverAckedChunks ?? 0
  if (!Number.isInteger(acked) || acked < 0) throw new StreamCryptoError('INVALID_OPTIONS', 'invalid serverAckedChunks')
  const k = await macKey(fek)
  let records = await store.readAll()
  let noncePrefix: Uint8Array, entries: Map<number, string>, prevMac: string, count: number, resumed = false

  if (records.length === 0) {
    if (acked > 0) throw new StreamCryptoError('LEDGER_BEHIND', 'server holds chunks but no ledger exists; the upload cannot be resumed safely')
    noncePrefix = globalThis.crypto.getRandomValues(new Uint8Array(8))
    const pre = b64(noncePrefix)
    const header: LedgerRecord = { kind: 'header', v: 1, mediaId, noncePrefix: pre, mac: await headerMac(k, mediaId, pre) }
    try { await store.append(header) } catch { throw new StreamCryptoError('LEDGER_STORE_FAILED', 'could not persist ledger header') }
    entries = new Map(); prevMac = header.mac as string; count = 0
  } else {
    const v = await verifyLedger(k, mediaId, records)
    noncePrefix = v.noncePrefix; entries = v.entries; prevMac = v.lastMac; count = v.count; resumed = true
    if (acked > count) throw new StreamCryptoError('LEDGER_BEHIND', `ledger records ${count} chunks but the server acknowledged ${acked}`)
  }

  const startIndex = acked
  let nextToRecord = count // chunks < count are already recorded and are only verified, never rewritten
  const stream = createEncryptStream(fek, mediaId, {
    noncePrefix, startIndex,
    knownPlaintextDigests: entries, // mandatory: enforced for every chunk that was ever sealed
    onChunkSealed: async (info: SealedChunkInfo) => {
      if (info.index < nextToRecord) return // identical re-seal (checked by knownPlaintextDigests)
      if (info.index !== nextToRecord) throw new StreamCryptoError('LEDGER_TAMPERED', 'chunk index gap while recording ledger')
      const rec: LedgerRecord = { kind: 'chunk', index: info.index, ledger: info.ledger, ciphertextSha256: info.ciphertextSha256, mac: await chunkMac(k, prevMac, info.index, info.ledger, info.ciphertextSha256) }
      try { await store.append(rec) } catch { throw new StreamCryptoError('LEDGER_STORE_FAILED', 'could not persist ledger record; chunk not released') }
      prevMac = rec.mac; nextToRecord++
    },
  })
  return { stream, startIndex, noncePrefix, resumed }
}
