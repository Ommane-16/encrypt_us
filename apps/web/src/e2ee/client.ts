import * as C from '@encryptus/crypto'
import { BlobSink, TransferClientError, type DownloadSink } from '@encryptus/transfer'
import { E2eeError } from './errors'
import type { KeyStore, StoredKey } from './keystore'
import { observePeer, acceptKeyChange, markVerified, type TrustStore, type TrustState } from './trust'

// ── Transport contract (implemented over axios in ../api.ts; over the real services in tests) ───────────────
export interface PublicKeyInfo {
  id: string; userId: string; version: number; algorithm: string; publicKey: string
  signingPublicKey: string | null; keyFormat: number; fingerprint: string; status: string
}
export interface EnvelopeDto {
  recipientId: string; recipientKeyId: string; envelopeVersion: number; algorithm: string
  ephemeralPublicKey: string; salt: string; iv: string; wrappedKey: string
}
export interface MyEnvelope extends EnvelopeDto { id: string; mediaId: string; recipientKeyVersion: number; recipientKeyStatus: string }
export interface SecureMessageDto {
  id: string; conversationId: string; senderId: string; type: string; createdAt: string; isDeleted?: boolean; replyToId?: string | null
  sender?: { id: string; name: string }
  secure?: {
    ciphertext: string; iv: string; senderKeyId: string; signature: string; signedAt: string; manifest: C.MessageManifest
    envelopes: EnvelopeDto[]
    senderKey: { id: string; userId: string; publicKey: string; signingPublicKey: string | null; keyFormat: number; status: string } | null
  }
}
export interface DecryptedMessage {
  id: string; conversationId: string; senderId: string; senderName?: string; createdAt: string; replyToId: string | null
  text: string; sender: { status: SenderStatus; keyId?: string }
}
export interface SecureSendPolicy {
  securityPreset: string; expirationDate?: string; expirationMode?: string; maxViews: number | null
  maxViewingDurationSecs: number | null; downloadDisabled: boolean; forwardDisabled: boolean
  watermarkRequired: boolean; screenshotWarning: boolean; auditAccess: boolean
}
export interface OpenResult {
  sessionId: string
  media: {
    id: string; filename: string; mimeType: string; fileSize: number; ciphertextSize: number; partsRoot: string
    encryptionVersion: number; fileAlgorithm: string; chunkSize: number; owner?: { id: string; name: string; username: string }
  }
  envelopes: MyEnvelope[]
  policy: any
  signature: { signature: string; manifest: C.MediaManifest } | null
  senderKey: { id: string; userId: string; version: number; status: string; keyFormat: number; publicKey: string; signingPublicKey: string | null; fingerprint: string } | null
}
export interface E2eeApi {
  getMyKeys(): Promise<PublicKeyInfo[]>
  registerKey(bundle: { publicKey: string; signingPublicKey: string }): Promise<PublicKeyInfo>
  rotateKey(bundle: { publicKey: string; signingPublicKey: string }, currentPassword: string): Promise<PublicKeyInfo>
  getActiveKey(userId: string): Promise<PublicKeyInfo>
  getConversationKeys(conversationId: string): Promise<{ keys: Array<{ user: { id: string; name: string }; key: PublicKeyInfo }>; missing: Array<{ id: string; name: string }> }>
  getBackup(): Promise<{ keyId: string; blob: C.KeyBackup } | null>
  putBackup(keyId: string, blob: C.KeyBackup): Promise<void>
  /** Streaming, resumable, client-side-encrypted upload of `blob` (bounded memory). Returns the completed object. */
  uploadObject(blob: Blob, o: UploadObjectOptions): Promise<{ objectId: string; partsRoot: string; ciphertextSize: number }>
  /** Links a completed upload to a media record + envelopes + signed manifest. Idempotent on mediaId. */
  finalizeE2ee(metadata: Record<string, unknown>): Promise<{ id: string }>
  /** E2EE text message (type SECURE_TEXT): ciphertext + per-recipient envelopes + signature. */
  sendSecureMessage(conversationId: string, message: Record<string, unknown>): Promise<SecureMessageDto>
  getMessages(conversationId: string, o?: { cursor?: string; after?: string; limit?: number }): Promise<SecureMessageDto[]>
  sendMessage(conversationId: string, data: { type: string; mediaId: string }): Promise<any>
  getMyEnvelopes(mediaId: string): Promise<MyEnvelope[]>
  openMedia(mediaId: string): Promise<OpenResult>
  /** Ranged, streamed download + incremental decryption into `o.sink`; verifies the signed digest root before the sink commits. */
  downloadObject(mediaId: string, sessionId: string, o: DownloadObjectOptions): Promise<void>
  /** Same, for a secure-link download token. */
  downloadLinkObject(linkToken: string, downloadToken: string, o: DownloadObjectOptions): Promise<void>
}

export interface UploadObjectOptions {
  fek: Uint8Array; mediaId: string; ledger: C.LedgerStore & { clear?(): Promise<void> }
  sessionId?: string; onSession?(id: string): void | Promise<void>
  onProgress?(p: { sentBytes: number; totalBytes: number; partsDone: number; partCount: number }): void
  signal?: AbortSignal
}
export interface DownloadObjectOptions {
  fek: Uint8Array; mediaId: string; sink: DownloadSink; plaintextSize: number; expectPartsRoot: string
  onProgress?(p: { plaintextBytes: number; chunks: number }): void
  signal?: AbortSignal
}

/** Durable record that lets an interrupted upload be resumed after the page is closed: holds only the sender's OWN envelope
 *  (the FEK wrapped to the sender's non-extractable key) and the upload session id, never the raw key. */
export interface PendingUpload { key: string; mediaId: string; uploadId?: string; keyId: string; ownEnvelope: EnvelopeDto; createdAt: number }
export interface PendingStore { get(key: string): Promise<PendingUpload | null>; put(r: PendingUpload): Promise<void>; delete(key: string): Promise<void> }
export function memoryPendingStore(): PendingStore {
  const m = new Map<string, PendingUpload>()
  return { get: async (k) => m.get(k) ?? null, put: async (r) => { m.set(r.key, { ...r }) }, delete: async (k) => { m.delete(k) } }
}
export type LedgerFactory = (mediaId: string) => C.LedgerStore & { clear?(): Promise<void> }

const statusOf = (e: any): number | undefined => e?.response?.status ?? e?.status ?? (typeof e?.getStatus === 'function' ? e.getStatus() : undefined)
const bodyOf = (e: any): any => e?.response?.data ?? (typeof e?.getResponse === 'function' ? e.getResponse() : undefined)
const msgOf = (e: any): string => {
  const b = bodyOf(e)
  return String((typeof b === 'object' ? b?.message ?? b?.code : b) ?? e?.message ?? '')
}

/** Translate a transport error into a typed, user-presentable error. */
export function classify(e: unknown): E2eeError {
  if (e instanceof E2eeError) return e
  if (e instanceof TransferClientError) {
    if (e.code === 'ABORTED') return new E2eeError('CANCELLED')
    if (e.code === 'INTEGRITY_FAILED' || e.code === 'PROTOCOL' || e.code === 'OBJECT_CHANGED' || e.code === 'SERVER_PART_MISMATCH') return new E2eeError('INTEGRITY_FAILED')
    if (e.code === 'TRUNCATED' || e.code === 'OBJECT_CORRUPT') return new E2eeError('DOWNLOAD_INCOMPLETE')
    if (e.code === 'NETWORK' || e.code === 'SERVER_BUSY') return new E2eeError('NETWORK')
    if (e.code === 'QUOTA_EXCEEDED' || e.code === 'TOO_LARGE' || e.code === 'TOO_MANY_UPLOADS') return new E2eeError('QUOTA', e.code)
    if (e.code === 'SOURCE_CHANGED' || e.code === 'LEDGER_BEHIND') return new E2eeError('SOURCE_CHANGED')
    if (e.status === 403 || e.code === 'HTTP_403') return new E2eeError('ACCESS_REVOKED')
    if (e.status === 404 || e.code === 'NOT_FOUND') return new E2eeError('ACCESS_EXPIRED')
    return new E2eeError('SERVER', e.code)
  }
  if ((e as any)?.name === 'StreamCryptoError') return new E2eeError((e as any).code === 'AUTH_FAILED' || (e as any).code === 'TRUNCATED' ? 'INTEGRITY_FAILED' : 'SERVER', (e as any).code)
  const status = statusOf(e), body = bodyOf(e), msg = msgOf(e), code = typeof body === 'object' ? body?.code : undefined
  if (status === undefined) return new E2eeError('NETWORK')
  if (code === 'INCOMPLETE_UPLOAD') return new E2eeError('UPLOAD_INCOMPLETE')
  if (code === 'RECIPIENT_KEY_INACTIVE') return new E2eeError('RECIPIENT_KEY_REVOKED')
  if (code === 'KEY_UPGRADE_REQUIRED' || code === 'SENDER_KEY_INACTIVE') return new E2eeError('KEY_UPGRADE_REQUIRED')
  if (code === 'SIGNATURE_INVALID') return new E2eeError('SIGNATURE_INVALID')
  if (code === 'ENVELOPE_MISSING') return new E2eeError('ENVELOPE_MISSING')
  if (/revoked/i.test(msg)) return new E2eeError('ACCESS_REVOKED')
  if (/expired/i.test(msg)) return new E2eeError(/session/i.test(msg) ? 'SESSION_EXPIRED' : 'ACCESS_EXPIRED')
  if (/view limit/i.test(msg)) return new E2eeError('VIEW_LIMIT')
  return new E2eeError('SERVER', msg.slice(0, 200))
}

const retryable = (e: any) => { const s = statusOf(e); return s === undefined || s >= 500 || s === 429 }
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms))

export async function withRetry<T>(fn: () => Promise<T>, attempts = 3, baseDelayMs = 400): Promise<T> {
  let last: unknown
  for (let i = 0; i < attempts; i++) {
    try { return await fn() } catch (e) {
      last = e
      if (!retryable(e) || i === attempts - 1) break
      await sleep(baseDelayMs * 2 ** i)
    }
  }
  throw classify(last)
}

const toB64Url = (u: Uint8Array) => C.b64(u).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
const fromB64Url = (s: string) => {
  const p = s.replace(/-/g, '+').replace(/_/g, '/')
  return C.unb64(p + '='.repeat((4 - (p.length % 4)) % 4))
}

export type IdentityStatus =
  | { status: 'READY'; keyId: string; publicKey: string }
  | { status: 'SETUP_REQUIRED' }                                  // no key yet: a recovery passphrase is needed to create one
  | { status: 'KEY_MISSING_LOCALLY'; serverKeyId: string }        // recover from backup, or create a new key
  | { status: 'UPGRADE_REQUIRED'; serverKeyId: string }           // legacy key without a signing key

export type SenderStatus = 'SELF' | 'VERIFIED' | 'UNVERIFIED' | 'PREVIOUS_KEY' | 'UNSIGNED_LEGACY'
export interface SafetyInfo {
  peerId: string; safetyNumber: string; qrPayload: string; state: TrustState | 'CHANGED'; peerKeyId: string; peerFingerprint: string
}

export class E2eeClient {
  private api: E2eeApi
  private store: KeyStore
  private trust: TrustStore
  private pending: PendingStore
  private ledgers: LedgerFactory
  constructor(api: E2eeApi, store: KeyStore, trust: TrustStore, opts: { pending?: PendingStore; ledgers?: LedgerFactory } = {}) {
    this.api = api
    this.store = store
    this.trust = trust
    this.pending = opts.pending ?? memoryPendingStore()
    // Browsers MUST pass a durable ledger (IndexedDbLedgerStore); the in-memory default is for tests and non-persistent callers.
    this.ledgers = opts.ledgers ?? (() => new C.MemoryLedgerStore())
  }

  private async fingerprintOf(k: Pick<PublicKeyInfo, 'publicKey' | 'signingPublicKey'>) {
    // Computed locally - the server-reported fingerprint string is never trusted for pinning or safety numbers.
    return C.bundleFingerprint(k.publicKey, k.signingPublicKey)
  }

  // ── identity: detection, creation, rotation, recovery ────────────────
  /** Read-only: tells the UI what to do. Never creates or replaces a key. */
  async ensureIdentity(userId: string): Promise<IdentityStatus> {
    const [serverKeys, local] = await Promise.all([withRetry(() => this.api.getMyKeys()), this.store.list(userId)])
    const active = serverKeys.find((k) => k.status === 'ACTIVE')
    if (!active) return { status: 'SETUP_REQUIRED' }
    const mine = local.find((l) => l.keyId === active.id)
    if (!mine) return { status: 'KEY_MISSING_LOCALLY', serverKeyId: active.id }
    if (active.keyFormat !== 2 || !mine.signingKey) return { status: 'UPGRADE_REQUIRED', serverKeyId: active.id }
    return { status: 'READY', keyId: active.id, publicKey: active.publicKey }
  }

  private async persist(userId: string, keyId: string, b: { ecdhPublicKey: string; signingPublicKey: string; ecdhPrivateKeyJwk: JsonWebKey; signingPrivateKeyJwk: JsonWebKey }) {
    const keys = await C.importPrivateKeysNonExtractable(b.ecdhPrivateKeyJwk, b.signingPrivateKeyJwk)
    await this.store.put({ userId, keyId, publicKey: b.ecdhPublicKey, signingPublicKey: b.signingPublicKey, privateKey: keys.ecdh, signingKey: keys.signing, createdAt: Date.now() })
  }

  private static assertPassphrase(p: string) {
    if (typeof p !== 'string' || p.length < C.MIN_BACKUP_PASSPHRASE) throw new E2eeError('WEAK_PASSPHRASE')
  }

  /** First key: generated in this browser, encrypted backup uploaded, private keys kept only as non-extractable CryptoKeys. */
  async createIdentity(userId: string, recoveryPassphrase: string): Promise<IdentityStatus> {
    E2eeClient.assertPassphrase(recoveryPassphrase)
    const b = await C.generateIdentityBundle()
    try {
      const reg = await withRetry(() => this.api.registerKey({ publicKey: b.ecdhPublicKey, signingPublicKey: b.signingPublicKey }))
      const backup = await C.createBackup([{ keyId: reg.id, ecdhJwk: b.ecdhPrivateKeyJwk, signingJwk: b.signingPrivateKeyJwk }], recoveryPassphrase, userId)
      await withRetry(() => this.api.putBackup(reg.id, backup))
      await this.persist(userId, reg.id, b)
      return { status: 'READY', keyId: reg.id, publicKey: reg.publicKey }
    } finally { b.ecdhPrivateKeyJwk.d = undefined; b.signingPrivateKeyJwk.d = undefined }
  }

  /**
   * Authenticated rotation (password step-up). Older private keys stay available (local store + the re-encrypted backup),
   * so old media remain readable. Requires the recovery passphrase to carry the old keys into the new backup.
   */
  async rotateIdentity(userId: string, currentPassword: string, recoveryPassphrase: string, opts: { discardOldBackup?: boolean } = {}): Promise<IdentityStatus> {
    E2eeClient.assertPassphrase(recoveryPassphrase)
    let prior: C.BackupRecord[] = []
    // discardOldBackup = the user lost their passphrase: earlier keys (and the media sent to them) are given up, explicitly.
    const existing = opts.discardOldBackup ? null : await withRetry(() => this.api.getBackup())
    if (existing) {
      try { prior = await C.openBackup(existing.blob, recoveryPassphrase, userId) } catch { throw new E2eeError('WRONG_PASSPHRASE') }
    }
    const b = await C.generateIdentityBundle()
    try {
      const reg = await withRetry(() => this.api.rotateKey({ publicKey: b.ecdhPublicKey, signingPublicKey: b.signingPublicKey }, currentPassword))
      const backup = await C.createBackup([...prior, { keyId: reg.id, ecdhJwk: b.ecdhPrivateKeyJwk, signingJwk: b.signingPrivateKeyJwk }], recoveryPassphrase, userId)
      await withRetry(() => this.api.putBackup(reg.id, backup))
      await this.persist(userId, reg.id, b)
      return { status: 'READY', keyId: reg.id, publicKey: reg.publicKey }
    } finally { b.ecdhPrivateKeyJwk.d = undefined; b.signingPrivateKeyJwk.d = undefined; for (const r of prior) { r.ecdhJwk.d = undefined; r.signingJwk.d = undefined } }
  }

  /** Second browser / cleared profile: restore ALL backed-up keys (old media stay readable) after proving they match the server's keys. */
  async recoverIdentity(userId: string, recoveryPassphrase: string): Promise<IdentityStatus> {
    const bk = await withRetry(() => this.api.getBackup())
    if (!bk) throw new E2eeError('BACKUP_NOT_FOUND')
    let records: C.BackupRecord[]
    try { records = await C.openBackup(bk.blob, recoveryPassphrase, userId) } catch { throw new E2eeError('WRONG_PASSPHRASE') }
    const serverKeys = await withRetry(() => this.api.getMyKeys())
    const active = serverKeys.find((k) => k.status === 'ACTIVE')
    if (!active || !records.some((r) => r.keyId === active.id)) throw new E2eeError('BACKUP_MISMATCH')
    try {
      for (const r of records) {
        const srv = serverKeys.find((k) => k.id === r.keyId)
        if (!srv || !srv.signingPublicKey) continue
        const keys = await C.importPrivateKeysNonExtractable(r.ecdhJwk, r.signingJwk)
        await this.assertKeyPairMatches(srv, keys.ecdh, keys.signing) // a tampered backup cannot install foreign keys
        await this.store.put({ userId, keyId: r.keyId, publicKey: srv.publicKey, signingPublicKey: srv.signingPublicKey, privateKey: keys.ecdh, signingKey: keys.signing, createdAt: Date.now() })
      }
    } finally { for (const r of records) { r.ecdhJwk.d = undefined; r.signingJwk.d = undefined } }
    return this.ensureIdentity(userId)
  }

  private async assertKeyPairMatches(srv: PublicKeyInfo, ecdh: CryptoKey, signing: CryptoKey) {
    try {
      const fek = C.generateFek(), ctx = C.envelopeContext('self-test', 'self-test', 'self-test')
      const back = await C.unwrapFek(await C.wrapFek(fek, srv.publicKey, ctx), ecdh, ctx)
      if (Buffer_equal(back, fek) === false) throw new Error('ecdh')
      const m: C.MediaManifest = { mediaId: 'x', conversationId: 'x', senderId: 'x', senderKeyId: 'x', partsRoot: '0', plaintextSize: 0, filename: 'x', mimeType: 'x/x', signedAt: 'x', recipients: [] }
      if (!(await C.verifyManifest(m, await C.signManifest(m, signing), srv.signingPublicKey!))) throw new Error('sig')
    } catch { throw new E2eeError('BACKUP_MISMATCH') }
  }

  async hasBackup(): Promise<boolean> { return !!(await withRetry(() => this.api.getBackup())) }

  // ── contact verification ──────────────────────────────────────────────
  private async activeOf(userId: string) {
    return (await withRetry(() => this.api.getMyKeys())).find((k) => k.status === 'ACTIVE' && k.userId === userId)
  }

  /** Safety number + QR payload from the keys the server CURRENTLY reports; `state: 'CHANGED'` if they differ from what is pinned. */
  async getSafetyInfo(selfId: string, peerId: string): Promise<SafetyInfo> {
    const [mine, theirs] = [await this.activeOf(selfId), await withRetry(() => this.api.getActiveKey(peerId))]
    if (!mine) throw new E2eeError('SENDER_KEY_MISSING')
    const [mf, tf] = [await this.fingerprintOf(mine), await this.fingerprintOf(theirs)]
    const obs = await observePeer(this.trust, selfId, peerId, { id: theirs.id, fingerprint: tf })
    const a = { userId: selfId, fingerprint: mf }, b = { userId: peerId, fingerprint: tf }
    return {
      peerId, peerKeyId: theirs.id, peerFingerprint: tf,
      safetyNumber: await C.safetyNumber(a, b), qrPayload: await C.verificationPayload(a, b),
      state: obs.kind === 'CHANGED' ? 'CHANGED' : obs.state,
    }
  }

  /** Marks the contact verified ONLY if what was scanned/typed equals the payload derived from the keys on this device. */
  async verifyContact(selfId: string, peerId: string, scannedPayload?: string): Promise<boolean> {
    const info = await this.getSafetyInfo(selfId, peerId)
    if (info.state === 'CHANGED') throw new E2eeError('KEY_CHANGED', undefined, { peers: [{ userId: peerId }] })
    if (scannedPayload !== undefined && scannedPayload.trim() !== info.qrPayload) return false
    await markVerified(this.trust, selfId, peerId)
    return true
  }

  async acceptContactKeyChange(selfId: string, peerId: string) {
    const theirs = await withRetry(() => this.api.getActiveKey(peerId))
    await acceptKeyChange(this.trust, selfId, peerId, { id: theirs.id, fingerprint: await this.fingerprintOf(theirs) })
  }

  async getContactTrust(selfId: string, peerId: string) { return this.trust.get(selfId, peerId) }

  // ── Secure Send ───────────────────────────────────────────────────────
  /** Stable identity of "this file for this conversation" so an interrupted upload can be found again after a reload. */
  private pendingKey(userId: string, conversationId: string, f: { name: string; blob: Blob & { lastModified?: number } }) {
    return `${userId}|${conversationId}|${f.name}|${f.blob.size}|${f.blob.lastModified ?? 0}`
  }

  /** Abandon an interrupted upload for this file (deletes the server-side session and the local resume state). */
  async discardPending(opts: { userId: string; conversationId: string; file: { name: string; blob: Blob } }) {
    const key = this.pendingKey(opts.userId, opts.conversationId, opts.file)
    const p = await this.pending.get(key)
    if (!p) return
    await this.ledgers(p.mediaId).clear?.().catch(() => {})
    await this.pending.delete(key)
  }

  async secureSend(opts: {
    userId: string; conversationId: string
    /** `blob` is streamed from disk by the browser (File) - it is never read whole into memory. */
    file: { name: string; type: string; blob: Blob }
    policy: SecureSendPolicy
    /** Organization conversations only: PUBLIC | INTERNAL | CONFIDENTIAL | HIGHLY_CONFIDENTIAL | RESTRICTED (server-enforced). */
    classification?: string
    onProgress?: (label: string, pct: number) => void
    signal?: AbortSignal
  }) {
    const { userId, conversationId, file, policy } = opts
    const progress = opts.onProgress ?? (() => {})
    if (file.blob.size < 1) throw new E2eeError('SERVER', 'empty file')

    progress('Checking your secure key…', 3)
    const identity = await this.ensureIdentity(userId)
    if (identity.status === 'UPGRADE_REQUIRED') throw new E2eeError('KEY_UPGRADE_REQUIRED')
    if (identity.status !== 'READY') throw new E2eeError('SENDER_KEY_MISSING')
    const mine = (await this.store.list(userId)).find((k) => k.keyId === identity.keyId)!

    progress('Fetching recipients’ public keys…', 6)
    const ck = await withRetry(() => this.api.getConversationKeys(conversationId))
    if (ck.missing.length) throw new E2eeError('RECIPIENT_KEY_MISSING', ck.missing.map((m) => m.name).join(', '))
    const own = ck.keys.find((k) => k.user.id === userId)
    if (!own || own.key.id !== identity.keyId) throw new E2eeError('SENDER_KEY_MISSING')

    const changed: Array<{ userId: string; name?: string }> = []
    for (const k of ck.keys) {
      if (k.key.algorithm !== C.KEY_ALGORITHM || k.key.keyFormat !== 2 || !k.key.signingPublicKey) throw new E2eeError('UNSUPPORTED_VERSION', k.user.name)
      try { await C.assertValidPublicKey(k.key.publicKey); await C.assertValidPublicKey(k.key.signingPublicKey) } catch { throw new E2eeError('ENVELOPE_INVALID') }
      if (k.user.id === userId) continue
      const obs = await observePeer(this.trust, userId, k.user.id, { id: k.key.id, fingerprint: await this.fingerprintOf(k.key) })
      if (obs.kind === 'CHANGED') changed.push({ userId: k.user.id, name: k.user.name })
    }
    if (changed.length) throw new E2eeError('KEY_CHANGED', changed.map((c) => c.name).join(', '), { peers: changed })

    const wrapFor = async (fek: Uint8Array, mediaId: string): Promise<EnvelopeDto[]> => {
      const out: EnvelopeDto[] = []
      for (const k of ck.keys) {
        const w = await C.wrapFek(fek, k.key.publicKey, C.envelopeContext(mediaId, k.user.id, k.key.id))
        out.push({
          recipientId: k.user.id, recipientKeyId: k.key.id, envelopeVersion: C.ENVELOPE_VERSION, algorithm: C.WRAP_ALGORITHM,
          ephemeralPublicKey: w.ephemeralPublicKey, salt: w.salt, iv: w.iv, wrappedKey: w.wrapped,
        })
      }
      return out
    }

    // Resume an interrupted upload of the SAME file, or start a new one. The media id is chosen by the client because it is bound
    // into every chunk, every envelope and the sender signature. The FEK exists only in memory; for resume it is recoverable only
    // through the sender's own envelope (needs the non-extractable private key).
    const pkey = this.pendingKey(userId, conversationId, file)
    let pend = await this.pending.get(pkey)
    let fek: Uint8Array
    if (pend && pend.keyId === identity.keyId) {
      try { fek = await this.unwrapFromAny(userId, pend.mediaId, [{ ...pend.ownEnvelope, id: '', mediaId: pend.mediaId, recipientKeyVersion: 0, recipientKeyStatus: 'ACTIVE' }]) }
      catch { await this.pending.delete(pkey); pend = null; fek = C.generateFek() }
    } else { pend = null; fek = C.generateFek() }
    try {
      if (!pend) {
        const mediaId = crypto.randomUUID()
        const ownEnvelope = (await wrapFor(fek, mediaId)).find((e) => e.recipientId === userId && e.recipientKeyId === identity.keyId)!
        pend = { key: pkey, mediaId, keyId: identity.keyId, ownEnvelope, createdAt: Date.now() }
        await this.pending.put(pend)
      }
      const mediaId = pend.mediaId
      const resumed = !!pend.uploadId
      const ledger = this.ledgers(mediaId)

      progress(resumed ? 'Resuming encrypted upload…' : 'Encrypting and uploading…', 10)
      const total = file.blob.size
      let up
      try {
        up = await this.api.uploadObject(file.blob, {
          fek, mediaId, ledger, sessionId: pend.uploadId, signal: opts.signal,
          onSession: async (id) => { pend!.uploadId = id; await this.pending.put(pend!) },
          onProgress: (p) => progress(`Encrypting and uploading… ${Math.round((p.sentBytes / total) * 100)}%`, 10 + Math.round((p.sentBytes / total) * 78)),
        })
      } catch (e) { throw classify(e) } // pending state is kept: the upload can be resumed

      progress('Wrapping the file key for each recipient…', 90)
      const envelopes = await wrapFor(fek, mediaId)
      const filename = C.sanitizeFilename(file.name) || 'file'
      const mimeType = file.type || 'application/octet-stream'
      const manifest: C.MediaManifest = {
        mediaId, conversationId, senderId: userId, senderKeyId: identity.keyId, partsRoot: up.partsRoot, plaintextSize: total,
        filename, mimeType, signedAt: new Date().toISOString(), recipients: envelopes.map((e) => ({ userId: e.recipientId, keyId: e.recipientKeyId })),
      }
      const signature = await C.signManifest(manifest, mine.signingKey!)
      const metadata = {
        mediaId, conversationId, uploadId: up.objectId, encryptionVersion: C.ENVELOPE_VERSION, fileAlgorithm: C.FILE_ALGORITHM, chunkSize: C.CHUNK_SIZE,
        filename, mimeType, plaintextSize: total, ciphertextSize: up.ciphertextSize, partsRoot: up.partsRoot,
        senderKeyId: identity.keyId, signedAt: manifest.signedAt, signature, policy, envelopes,
        ...(opts.classification ? { classification: opts.classification } : {}),
      }

      progress('Finalizing…', 94)
      // Idempotent on mediaId: a retry after a lost response returns the existing record instead of duplicating it.
      await withRetry(() => this.api.finalizeE2ee(metadata))
      progress('Sending secure message…', 97)
      const msg = await withRetry(() => this.api.sendMessage(conversationId, { type: 'SECURE_MEDIA', mediaId }))
      await this.pending.delete(pkey)
      progress('Done', 100)
      return msg
    } finally {
      fek.fill(0) // best-effort scrub
    }
  }

  // ── Secure Viewer ─────────────────────────────────────────────────────
  private async unwrapFromAny(userId: string, mediaId: string, envelopes: MyEnvelope[]): Promise<Uint8Array> {
    if (!envelopes.length) throw new E2eeError('ENVELOPE_MISSING')
    const local = await this.store.list(userId)
    let sawLocalKey = false
    for (const env of envelopes) {
      if (env.envelopeVersion !== C.ENVELOPE_VERSION || env.algorithm !== C.WRAP_ALGORITHM) throw new E2eeError('UNSUPPORTED_VERSION')
      const mine = local.find((l) => l.keyId === env.recipientKeyId)
      if (!mine) continue
      sawLocalKey = true
      try {
        return await C.unwrapFek(
          { ephemeralPublicKey: env.ephemeralPublicKey, salt: env.salt, iv: env.iv, wrapped: env.wrappedKey },
          mine.privateKey,
          C.envelopeContext(mediaId, userId, env.recipientKeyId), // recipient = the logged-in user, never server-supplied
        )
      } catch (e: any) {
        if (/invalid envelope/.test(String(e?.message))) throw new E2eeError('ENVELOPE_INVALID')
        throw new E2eeError('INVALID_MEDIA_CONTEXT') // AEAD failure: wrong key, wrong media/recipient context, or modified envelope
      }
    }
    throw new E2eeError(sawLocalKey ? 'INVALID_MEDIA_CONTEXT' : 'WRONG_PRIVATE_KEY')
  }

  /** Verifies WHO sent this and that nothing signed was altered. Blocks display on any failure. */
  private async verifySender(userId: string, mediaId: string, o: OpenResult): Promise<{ status: SenderStatus; userId: string; name?: string; keyId?: string }> {
    const owner = o.media.owner
    if (!o.signature || !o.senderKey) return { status: 'UNSIGNED_LEGACY', userId: owner?.id ?? '', name: owner?.name }
    const { manifest, signature } = o.signature, sk = o.senderKey
    const bad = () => new E2eeError('SIGNATURE_INVALID')

    if (sk.keyFormat !== 2 || !sk.signingPublicKey) throw bad()
    if (await this.fingerprintOf(sk) !== await C.bundleFingerprint(sk.publicKey, sk.signingPublicKey)) throw bad()
    if (!(await C.verifyManifest(manifest, signature, sk.signingPublicKey))) throw bad()
    // The signed statement must describe EXACTLY what we are looking at, and name us as an intended recipient.
    const myKeyIds = new Set(o.envelopes.map((e) => e.recipientKeyId))
    if (manifest.mediaId !== mediaId || o.media.id !== mediaId) throw bad()
    if (manifest.senderId !== sk.userId || manifest.senderKeyId !== sk.id) throw bad()
    if (owner && owner.id !== manifest.senderId) throw bad()
    // The signed digest root must equal what the server reports; the downloaded bytes are then verified against it before anything is released.
    if (manifest.partsRoot === undefined || manifest.partsRoot !== o.media.partsRoot) throw bad()
    if (manifest.plaintextSize !== o.media.fileSize || manifest.filename !== o.media.filename || manifest.mimeType !== o.media.mimeType) throw bad()
    if (!manifest.recipients.some((r) => r.userId === userId && myKeyIds.has(r.keyId))) throw bad()
    if (sk.status === 'REVOKED') throw new E2eeError('SENDER_KEY_REVOKED')

    if (sk.userId === userId) {
      const local = (await this.store.list(userId)).find((k) => k.keyId === sk.id)
      if (local && local.signingPublicKey !== sk.signingPublicKey) throw bad()
      return { status: 'SELF', userId: sk.userId, name: owner?.name, keyId: sk.id }
    }
    const obs = await observePeer(this.trust, userId, sk.userId, { id: sk.id, fingerprint: await this.fingerprintOf(sk) })
    if (obs.kind === 'CHANGED') throw new E2eeError('KEY_CHANGED', owner?.name, { peers: [{ userId: sk.userId, name: owner?.name }] })
    const status: SenderStatus = obs.kind === 'PREVIOUS' ? 'PREVIOUS_KEY' : obs.state === 'VERIFIED' ? 'VERIFIED' : 'UNVERIFIED'
    return { status, userId: sk.userId, name: owner?.name, keyId: sk.id }
  }

  /**
   * 1) pre-flight: fetch MY envelope and prove we can unwrap it (no view is consumed if we cannot)
   * 2) open: server enforces policy, counts the view, returns a session
   * 3) verify the sender's signature over the manifest (blocks display on failure)
   * 4) stream ranged ciphertext, decrypt + authenticate every chunk locally, and hash the raw parts; the sink is only committed if the
   *    digest root equals the root the sender signed. On ANY failure the sink is aborted (no partial plaintext is presented).
   * `sink` defaults to an in-memory BlobSink (previews). Pass a file-backed sink for large downloads.
   */
  async openAndDecrypt(opts: { userId: string; mediaId: string; sink?: DownloadSink; signal?: AbortSignal; onProgress?: (label: string, pct: number) => void }) {
    const { userId, mediaId } = opts
    const progress = opts.onProgress ?? (() => {})
    const sink = opts.sink ?? new BlobSink()
    let fek: Uint8Array | null = null
    try {
      progress('Checking access…', 5)
      const pre = await withRetry(() => this.api.getMyEnvelopes(mediaId))
      fek = await this.unwrapFromAny(userId, mediaId, pre)

      progress('Starting secure session…', 12)
      const opened = await withRetry(() => this.api.openMedia(mediaId), 2)
      const m = opened.media
      if (m.encryptionVersion !== 1 || m.fileAlgorithm !== C.FILE_ALGORITHM || m.chunkSize !== C.CHUNK_SIZE) throw new E2eeError('UNSUPPORTED_VERSION')
      if (m.id !== mediaId) throw new E2eeError('INVALID_MEDIA_CONTEXT')
      if (m.ciphertextSize !== C.expectedCiphertextSize(m.fileSize)) throw new E2eeError('DOWNLOAD_INCOMPLETE')

      progress('Verifying sender…', 18)
      const sender = await this.verifySender(userId, mediaId, opened)
      const expectPartsRoot = opened.signature?.manifest.partsRoot ?? m.partsRoot

      progress('Downloading and decrypting…', 25)
      await this.api.downloadObject(mediaId, opened.sessionId, {
        fek, mediaId, sink, plaintextSize: m.fileSize, expectPartsRoot, signal: opts.signal,
        onProgress: (p) => progress('Downloading and decrypting…', 25 + Math.round((p.plaintextBytes / Math.max(1, m.fileSize)) * 73)),
      })
      progress('Ready', 100)
      return { blob: sink instanceof BlobSink ? sink.blob : undefined, media: m, policy: opened.policy, sessionId: opened.sessionId, sender }
    } catch (e) {
      throw classify(e)
    } finally {
      fek?.fill(0)
    }
  }

  // ── End-to-end encrypted messages ─────────────────────────────────────
  /**
   * Encrypts `text` for EVERY current member (fresh key per message), signs it, and sends it. If membership or someone's key changed
   * between fetching keys and sending, the server answers 409 and this re-fetches and re-encrypts (up to 3 times).
   */
  async sendSecureText(opts: { userId: string; conversationId: string; text: string; replyToId?: string | null }): Promise<SecureMessageDto> {
    const { userId, conversationId } = opts
    if (typeof opts.text !== 'string' || !opts.text.trim() || opts.text.length > C.MAX_MESSAGE_CHARS) throw new E2eeError('SERVER', 'message is empty or too long')
    const identity = await this.ensureIdentity(userId)
    if (identity.status === 'UPGRADE_REQUIRED') throw new E2eeError('KEY_UPGRADE_REQUIRED')
    if (identity.status !== 'READY') throw new E2eeError('SENDER_KEY_MISSING')
    const mine = (await this.store.list(userId)).find((k) => k.keyId === identity.keyId)!
    let last: unknown
    for (let attempt = 0; attempt < 3; attempt++) {
      const ck = await withRetry(() => this.api.getConversationKeys(conversationId))
      if (ck.missing.length) throw new E2eeError('RECIPIENT_KEY_MISSING', ck.missing.map((m) => m.name).join(', '))
      const own = ck.keys.find((k) => k.user.id === userId)
      if (!own || own.key.id !== identity.keyId) throw new E2eeError('SENDER_KEY_MISSING')
      const changed: Array<{ userId: string; name?: string }> = []
      for (const k of ck.keys) {
        if (k.key.algorithm !== C.KEY_ALGORITHM || k.key.keyFormat !== 2 || !k.key.signingPublicKey) throw new E2eeError('UNSUPPORTED_VERSION', k.user.name)
        try { await C.assertValidPublicKey(k.key.publicKey); await C.assertValidPublicKey(k.key.signingPublicKey) } catch { throw new E2eeError('ENVELOPE_INVALID') }
        if (k.user.id === userId) continue
        const obs = await observePeer(this.trust, userId, k.user.id, { id: k.key.id, fingerprint: await this.fingerprintOf(k.key) })
        if (obs.kind === 'CHANGED') changed.push({ userId: k.user.id, name: k.user.name })
      }
      if (changed.length) throw new E2eeError('KEY_CHANGED', changed.map((c) => c.name).join(', '), { peers: changed })

      const messageId = crypto.randomUUID(), key = C.generateFek()
      try {
        const aad = C.messageAad(conversationId, messageId, userId, identity.keyId)
        const enc = await C.encryptMessage(opts.text, key, aad)
        const envelopes: EnvelopeDto[] = []
        for (const k of ck.keys) {
          const w = await C.wrapFek(key, k.key.publicKey, C.envelopeContext(messageId, k.user.id, k.key.id))
          envelopes.push({ recipientId: k.user.id, recipientKeyId: k.key.id, envelopeVersion: C.ENVELOPE_VERSION, algorithm: C.WRAP_ALGORITHM, ephemeralPublicKey: w.ephemeralPublicKey, salt: w.salt, iv: w.iv, wrappedKey: w.wrapped })
        }
        const manifest: C.MessageManifest = {
          messageId, conversationId, senderId: userId, senderKeyId: identity.keyId, ciphertextSha256: enc.ciphertextSha256, signedAt: new Date().toISOString(),
          replyToId: opts.replyToId ?? null, recipients: envelopes.map((e) => ({ userId: e.recipientId, keyId: e.recipientKeyId })),
        }
        const signature = await C.signMessageManifest(manifest, mine.signingKey!)
        return await this.api.sendSecureMessage(conversationId, { id: messageId, ciphertext: enc.ciphertext, iv: enc.iv, senderKeyId: identity.keyId, signedAt: manifest.signedAt, signature, replyToId: opts.replyToId ?? null, envelopes })
      } catch (e: any) {
        last = e
        const code = e?.response?.data?.code ?? e?.response?.data?.message?.code
        if (code === 'MEMBERS_CHANGED' || code === 'RECIPIENT_KEY_INACTIVE') continue // fetch fresh keys and re-encrypt
        throw classify(e)
      } finally { key.fill(0) }
    }
    throw classify(last)
  }

  /**
   * Verifies and decrypts one message for `userId`. Order: (1) the sender's key bundle must match its fingerprint and verify the
   * signed manifest, (2) the manifest must describe exactly this message (ids, sender, ciphertext hash, our recipient entry),
   * (3) key pinning (TOFU / verified), (4) only then unwrap the message key and decrypt. Throws E2eeError on ANY problem.
   */
  async decryptMessage(userId: string, m: SecureMessageDto): Promise<DecryptedMessage> {
    const s = m.secure
    if (!s || !s.senderKey) throw new E2eeError('SIGNATURE_INVALID')
    const sk = s.senderKey, bad = () => new E2eeError('SIGNATURE_INVALID')
    try {
      if (sk.keyFormat !== 2 || !sk.signingPublicKey) throw bad()
      if (await this.fingerprintOf(sk as any) !== await C.bundleFingerprint(sk.publicKey, sk.signingPublicKey)) throw bad()
      if (!(await C.verifyMessageManifest(s.manifest, s.signature, sk.signingPublicKey))) throw bad()
      const mf = s.manifest, myKeyIds = new Set(s.envelopes.filter((e) => e.recipientId === userId).map((e) => e.recipientKeyId))
      if (mf.messageId !== m.id || mf.conversationId !== m.conversationId || mf.senderId !== m.senderId || mf.senderId !== sk.userId || mf.senderKeyId !== sk.id || s.senderKeyId !== sk.id) throw bad()
      if (mf.signedAt !== s.signedAt || (mf.replyToId ?? null) !== (m.replyToId ?? null)) throw bad()
      const ctBytes = C.unb64(s.ciphertext)
      if (mf.ciphertextSha256 !== (await C.sha256Hex(ctBytes))) throw new E2eeError('INTEGRITY_FAILED')
      if (!mf.recipients.some((r) => r.userId === userId && myKeyIds.has(r.keyId))) throw bad()
      if (sk.status === 'REVOKED') throw new E2eeError('SENDER_KEY_REVOKED')

      let status: SenderStatus
      if (sk.userId === userId) {
        const local = (await this.store.list(userId)).find((k) => k.keyId === sk.id)
        if (local && local.signingPublicKey !== sk.signingPublicKey) throw bad()
        status = 'SELF'
      } else {
        const obs = await observePeer(this.trust, userId, sk.userId, { id: sk.id, fingerprint: await this.fingerprintOf(sk as any) })
        if (obs.kind === 'CHANGED') throw new E2eeError('KEY_CHANGED', m.sender?.name, { peers: [{ userId: sk.userId, name: m.sender?.name }] })
        status = obs.kind === 'PREVIOUS' ? 'PREVIOUS_KEY' : obs.state === 'VERIFIED' ? 'VERIFIED' : 'UNVERIFIED'
      }
      const mine = s.envelopes.filter((e) => e.recipientId === userId).map((e) => ({ ...e, id: '', mediaId: m.id, recipientKeyVersion: 0, recipientKeyStatus: 'ACTIVE' }))
      const key = await this.unwrapFromAny(userId, m.id, mine)
      try {
        const text = await C.decryptMessage(s.ciphertext, s.iv, key, C.messageAad(m.conversationId, m.id, mf.senderId, mf.senderKeyId))
        return { id: m.id, conversationId: m.conversationId, senderId: m.senderId, senderName: m.sender?.name, createdAt: m.createdAt, replyToId: m.replyToId ?? null, text, sender: { status, keyId: sk.id } }
      } catch { throw new E2eeError('INTEGRITY_FAILED') } finally { key.fill(0) }
    } catch (e) { throw classify(e) }
  }

  /**
   * Message search that respects the encryption model: the server cannot search ciphertext, so history is fetched, decrypted and
   * matched HERE, in the browser. Only messages this device can decrypt are searchable; scans at most `maxMessages` recent messages.
   */
  async searchMessages(opts: { userId: string; conversationId: string; query: string; maxMessages?: number }) {
    const q = opts.query.trim().toLowerCase(); if (!q) return []
    const out: DecryptedMessage[] = []; let cursor: string | undefined, scanned = 0
    const cap = opts.maxMessages ?? 1000
    while (scanned < cap) {
      const page = await withRetry(() => this.api.getMessages(opts.conversationId, { cursor, limit: 100 }))
      if (!page.length) break
      for (const m of page) { if (m.type !== 'SECURE_TEXT' || !m.secure) continue; try { const d = await this.decryptMessage(opts.userId, m); if (d.text.toLowerCase().includes(q)) out.push(d) } catch { /* undecryptable: not searchable */ } }
      scanned += page.length; cursor = page[0].id
      if (page.length < 100) break
    }
    return out.sort((a, b) => a.createdAt.localeCompare(b.createdAt)) // chronological, oldest first
  }

  // ── Secure links (bearer capability; the secret never leaves the URL fragment) ───────────────────
  async createLinkEnvelope(opts: { userId: string; mediaId: string }) {
    const envs = await withRetry(() => this.api.getMyEnvelopes(opts.mediaId))
    const fek = await this.unwrapFromAny(opts.userId, opts.mediaId, envs)
    try {
      const secret = C.generateLinkSecret()
      const linkEnvelope = await C.encryptFekWithSecret(fek, secret, opts.mediaId)
      return { linkEnvelope, secretFragment: toB64Url(secret) }
    } finally {
      fek.fill(0)
    }
  }

  /** Secure link: the file key comes from the URL-fragment secret; ciphertext is streamed with the link's download token. */
  async decryptFromLink(
    payload: { media: { id: string; fileSize: number; ciphertextSize: number; partsRoot: string; encryptionVersion?: number }; linkEnvelope: { iv: string; wrapped: string }; download: { token: string } },
    linkToken: string, secretFragment: string,
    opts: { sink?: DownloadSink; signal?: AbortSignal; onProgress?: (p: { plaintextBytes: number; chunks: number }) => void } = {},
  ) {
    if (payload.media.encryptionVersion !== 1) throw new E2eeError('UNSUPPORTED_VERSION')
    let fek: Uint8Array
    try {
      fek = await C.decryptFekWithSecret(payload.linkEnvelope, fromB64Url(secretFragment), payload.media.id)
    } catch { throw new E2eeError('INVALID_MEDIA_CONTEXT') }
    const sink = opts.sink ?? new BlobSink()
    try {
      if (payload.media.ciphertextSize !== C.expectedCiphertextSize(payload.media.fileSize)) throw new E2eeError('DOWNLOAD_INCOMPLETE')
      await this.api.downloadLinkObject(linkToken, payload.download.token, {
        fek, mediaId: payload.media.id, sink, plaintextSize: payload.media.fileSize, expectPartsRoot: payload.media.partsRoot, signal: opts.signal, onProgress: opts.onProgress,
      })
      return { blob: sink instanceof BlobSink ? sink.blob : undefined }
    } catch (e) { throw classify(e) } finally { fek.fill(0) }
  }
}

function Buffer_equal(a: Uint8Array, b: Uint8Array) {
  if (a.length !== b.length) return false
  let d = 0
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]
  return d === 0
}

export type { StoredKey }
