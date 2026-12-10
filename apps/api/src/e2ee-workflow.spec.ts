/**
 * End-to-end workflow: REAL web client code (apps/web/src/e2ee/client.ts) driving the REAL server services
 * (KeysService, MediaE2eeService, MediaService, ConversationsService) over an in-memory Prisma fake.
 * What this does NOT cover: HTTP/JWT plumbing, Multer, Postgres, a real browser (IndexedDB, rendering).
 */
import { describe, it, expect, beforeEach } from 'vitest'
import * as fs from 'fs'
import { createHash } from 'crypto'
import { downloadAndDecrypt } from '@encryptus/transfer'
import * as C from '@encryptus/crypto'
import { E2eeClient, type E2eeApi } from '../../web/src/e2ee/client'
import { memoryKeyStore } from '../../web/src/e2ee/keystore'
import { memoryTrustStore } from '../../web/src/e2ee/trust'
import { E2eeError } from '../../web/src/e2ee/errors'
import { makeWorld, POLICY, dump, PASSWORD, enrollBundle, serviceFetch } from '../test/harness'

type W = Awaited<ReturnType<typeof makeWorld>>
const RP = 'correct horse battery staple' // recovery passphrase used by the tests
const rnd = (n: number) => { const u = new Uint8Array(n); for (let i = 0; i < n; i += 65536) crypto.getRandomValues(u.subarray(i, Math.min(n, i + 65536))); return u }
const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0
const live = (w: W, table: string, pred: (r: any) => boolean) => w.prisma.__tables[table].find(pred)
/** Digest root of a stored ciphertext object (parts: first = prefix + chunk 0, then one per chunk) - what the server records. */
const partsRootOf = (b: Buffer) => {
  const step = C.CHUNK_SIZE + 16, hs: string[] = []
  for (let off = 0, end = 8 + step; off < b.length; off = end, end = Math.min(b.length, end + step)) hs.push(createHash('sha256').update(b.subarray(off, Math.min(end, b.length))).digest('hex'))
  return createHash('sha256').update(`encryptus-parts-v1\n${hs.length}\n${hs.join('\n')}`).digest('hex')
}
/** openAndDecrypt + the plaintext as bytes (the client returns a Blob). */
const opn = async (c: E2eeClient, args: Parameters<E2eeClient['openAndDecrypt']>[0]) => { const r = await c.openAndDecrypt(args); return { ...r, bytes: new Uint8Array(await r.blob!.arrayBuffer()) } }
const code = async (p: Promise<unknown>) => { try { await p } catch (e: any) { return e instanceof E2eeError ? e.code : `RAW:${e?.message}` } return 'NO_ERROR' }

describe('Recipient-side encryption: complete workflow', () => {
  let w: W, A: E2eeClient, B: E2eeClient, Ccl: E2eeClient, E: E2eeClient

  beforeEach(async () => {
    w = await makeWorld()
    A = new E2eeClient(w.apiFor(w.alice.id), memoryKeyStore(), memoryTrustStore())
    B = new E2eeClient(w.apiFor(w.bob.id), memoryKeyStore(), memoryTrustStore())
    Ccl = new E2eeClient(w.apiFor(w.carol.id), memoryKeyStore(), memoryTrustStore())
    E = new E2eeClient(w.apiFor(w.eve.id), memoryKeyStore(), memoryTrustStore())
  })

  const send = (c: E2eeClient, uid: string, conv: string, bytes: Uint8Array, policy: any = POLICY) =>
    c.secureSend({ userId: uid, conversationId: conv, file: { name: 'secret.mp4', type: 'video/mp4', blob: new Blob([bytes as BlobPart]) }, policy })

  it('Alice → Bob: register keys, encrypt, wrap, upload, send, Bob unwraps+decrypts locally; Eve cannot; server never sees the FEK', async () => {
    expect((await A.createIdentity(w.alice.id, RP)).status).toBe('READY')
    expect((await B.createIdentity(w.bob.id, RP)).status).toBe('READY')
    const data = rnd(C.CHUNK_SIZE + 4321) // spans two chunks
    const msg = await send(A, w.alice.id, w.direct.id, data)
    expect(msg).toMatchObject({ type: 'SECURE_MEDIA', senderId: w.alice.id })
    expect(msg.media.encryptionVersion).toBe(1)

    const got = await opn(B, { userId: w.bob.id, mediaId: msg.mediaId })
    expect(same(got.bytes, data)).toBe(true)
    expect(got.media.filename).toBe('secret.mp4')
    expect(got.policy.watermarkRequired).toBe(true)

    // Server-side evidence: no plaintext, no FEK anywhere it can see.
    const everything = dump(w.prisma)
    const stored = fs.readFileSync(w.xfer.objectPath(live(w, 'media', (m) => m.id === msg.mediaId).storagePath))
    expect(Buffer.from(stored).includes(Buffer.from(data.subarray(0, 64)))).toBe(false)
    expect(everything).not.toContain(C.b64(data.subarray(0, 48)))

    // Eve: not a recipient → denied; and even a stolen envelope is useless without Bob's private key.
    expect(await code(opn(E, { userId: w.eve.id, mediaId: msg.mediaId }))).toBe('SERVER')
    const bobEnv = live(w, 'mediaKeyEnvelope', (e) => e.recipientId === w.bob.id)
    const eveKp = await C.generateIdentityKeyPair()
    await expect(C.unwrapFek({ ephemeralPublicKey: bobEnv.ephemeralPublicKey, salt: bobEnv.salt, iv: bobEnv.iv, wrapped: bobEnv.wrappedKey }, eveKp.privateKeyJwk, C.envelopeContext(msg.mediaId, w.bob.id, bobEnv.recipientKeyId))).rejects.toThrow()
  })

  it('the FEK is never in anything sent to the server (instrumented transport)', async () => {
    const store = memoryKeyStore()
    const seen: string[] = []
    const base = w.apiFor(w.alice.id)
    const spy: E2eeApi = {
      ...base,
      finalizeE2ee: async (meta) => { seen.push(JSON.stringify(meta)); return base.finalizeE2ee(meta) },
      sendMessage: async (id, d) => { seen.push(JSON.stringify(d)); return base.sendMessage(id, d) },
      registerKey: async (b) => { seen.push(b.publicKey, b.signingPublicKey); return base.registerKey(b) },
    }
    const A2 = new E2eeClient(spy, store, memoryTrustStore())
    await A2.createIdentity(w.alice.id, RP); await B.createIdentity(w.bob.id, RP)
    const msg = await A2.secureSend({ userId: w.alice.id, conversationId: w.direct.id, file: { name: 'x.bin', type: 'application/octet-stream', blob: new Blob([rnd(2000) as BlobPart]) }, policy: POLICY })

    const row0 = live(w, 'media', (m) => m.id === msg.mediaId); const ctBytes = fs.readFileSync(w.xfer.objectPath(row0.storagePath)); seen.push(C.b64(new Uint8Array(ctBytes)), ctBytes.toString('hex'))
    // Recover the real FEK the way only Alice can: unwrap HER envelope with HER private key.
    const [mine] = await store.list(w.alice.id)
    const env = live(w, 'mediaKeyEnvelope', (e) => e.mediaId === msg.mediaId && e.recipientId === w.alice.id)
    const fek = await C.unwrapFek({ ephemeralPublicKey: env.ephemeralPublicKey, salt: env.salt, iv: env.iv, wrapped: env.wrappedKey }, mine.privateKey, C.envelopeContext(msg.mediaId, w.alice.id, env.recipientKeyId))
    expect(fek.length).toBe(32)
    const blob = seen.join('|')
    expect(blob).not.toContain(C.b64(fek))
    expect(blob).not.toContain(Buffer.from(fek).toString('hex'))
    expect(blob).not.toMatch(/clientKeyMaterial|keyB64|privateKey|"d":/)
    expect(dump(w.prisma)).not.toContain(C.b64(fek))
    expect(mine.privateKey.extractable).toBe(false)
  })

  it('group: every recipient decrypts with their OWN key; a member without a registered key blocks the send (no silent downgrade)', async () => {
    await A.createIdentity(w.alice.id, RP); await B.createIdentity(w.bob.id, RP)
    const data = rnd(5000)
    expect(await code(send(A, w.alice.id, w.group.id, data))).toBe('RECIPIENT_KEY_MISSING') // carol has no key yet
    expect(await w.prisma.media.count({})).toBe(0)
    await Ccl.createIdentity(w.carol.id, RP)
    const msg = await send(A, w.alice.id, w.group.id, data, { ...POLICY, maxViews: null })
    expect((await opn(B, { userId: w.bob.id, mediaId: msg.mediaId })).bytes).toEqual(data)
    expect((await opn(Ccl, { userId: w.carol.id, mediaId: msg.mediaId })).bytes).toEqual(data)
    expect(await w.prisma.mediaKeyEnvelope.count({ where: { mediaId: msg.mediaId } })).toBe(3) // alice, bob, carol
    const wraps = w.prisma.__tables.mediaKeyEnvelope.map((e: any) => e.wrappedKey)
    expect(new Set(wraps).size).toBe(3) // independent envelopes
    expect((await opn(A, { userId: w.alice.id, mediaId: msg.mediaId })).bytes).toEqual(data) // sender can re-open
  })

  it('view limit: second open is refused with VIEW_LIMIT; wrong-browser attempts do not burn a view', async () => {
    await A.createIdentity(w.alice.id, RP); await B.createIdentity(w.bob.id, RP)
    const msg = await send(A, w.alice.id, w.direct.id, rnd(1000)) // maxViews = 1
    const freshBrowser = new E2eeClient(w.apiFor(w.bob.id), memoryKeyStore(), memoryTrustStore()) // Bob's account, but no private key here
    expect(await code(opn(freshBrowser, { userId: w.bob.id, mediaId: msg.mediaId }))).toBe('WRONG_PRIVATE_KEY')
    expect(live(w, 'mediaRecipient', (r) => r.recipientId === w.bob.id).viewCount).toBe(0)
    await opn(B, { userId: w.bob.id, mediaId: msg.mediaId })
    expect(await code(opn(B, { userId: w.bob.id, mediaId: msg.mediaId }))).toBe('VIEW_LIMIT')
  })

  it('revocation: Bob loses access immediately; Alice keeps access; audit trail remains', async () => {
    await A.createIdentity(w.alice.id, RP); await B.createIdentity(w.bob.id, RP)
    const msg = await send(A, w.alice.id, w.direct.id, rnd(1000), { ...POLICY, maxViews: null })
    await opn(B, { userId: w.bob.id, mediaId: msg.mediaId })
    await w.media.revoke(msg.mediaId, w.alice.id)
    expect(await code(opn(B, { userId: w.bob.id, mediaId: msg.mediaId }))).toBe('ACCESS_REVOKED')
    await expect(opn(A, { userId: w.alice.id, mediaId: msg.mediaId })).resolves.toBeTruthy()
    const events = (await w.prisma.auditLog.findMany({ where: { mediaId: msg.mediaId } })).map((e: any) => e.eventType)
    expect(events).toEqual(expect.arrayContaining(['MEDIA_UPLOADED', 'MEDIA_SHARED', 'MEDIA_VIEWED', 'MEDIA_REVOKED']))
  })

  it('expiry is enforced and reported', async () => {
    await A.createIdentity(w.alice.id, RP); await B.createIdentity(w.bob.id, RP)
    const msg = await send(A, w.alice.id, w.direct.id, rnd(1000), { ...POLICY, maxViews: null })
    live(w, 'accessPolicy', (p) => p.mediaId === msg.mediaId).expirationDate = new Date(Date.now() - 1000)
    expect(await code(opn(B, { userId: w.bob.id, mediaId: msg.mediaId }))).toBe('ACCESS_EXPIRED')
  })

  describe('malicious / faulty server', () => {
    let mediaId: string, data: Uint8Array, row: any
    beforeEach(async () => {
      await A.createIdentity(w.alice.id, RP); await B.createIdentity(w.bob.id, RP)
      data = rnd(C.CHUNK_SIZE * 2 + 100)
      mediaId = (await send(A, w.alice.id, w.direct.id, data, { ...POLICY, maxViews: null })).mediaId
      row = live(w, 'media', (m) => m.id === mediaId)
    })
    const pathOf = (r: any) => w.xfer.objectPath(r.storagePath)
    const rewrite = (mutate: (b: Buffer) => Buffer, fixMeta = true, fileSize?: number) => {
      const next = mutate(fs.readFileSync(pathOf(row)))
      fs.writeFileSync(pathOf(row), next)
      if (fixMeta) {
        row.ciphertextSize = BigInt(next.length)
        row.ciphertextHash = partsRootOf(next)
      }
      if (fileSize !== undefined) row.fileSize = BigInt(fileSize)
    }
    const open = () => opn(B, { userId: w.bob.id, mediaId })
    // The sender signature binds the ciphertext hash, so most tampering is caught by it FIRST (see the signed-variant test below).
    // To exercise the AEAD chunk layer in isolation (defence in depth), these tests strip the signature => "UNSIGNED_LEGACY" path.
    const strip = () => { row.signedManifest = null; row.senderSignature = null; row.senderKeyId = null }

    it('baseline decrypts', async () => { expect(same((await open()).bytes, data)).toBe(true) })
    it('bit-flip with stale checksum → INTEGRITY_FAILED', async () => { rewrite((b) => { b[500] ^= 1; return b }, false); expect(await code(open())).toBe('INTEGRITY_FAILED') })
    it('bit-flip with the server recomputing the checksum → chunk authentication fails', async () => {
      strip(); rewrite((b) => { b[500] ^= 1; return b }); expect(await code(open())).toBe('INTEGRITY_FAILED') })
    it('truncated download → DOWNLOAD_INCOMPLETE', async () => { rewrite((b) => b.subarray(0, b.length - 5), false); expect(await code(open())).toBe('DOWNLOAD_INCOMPLETE') })
    it('dropped trailing chunk, sizes+hash rewritten, file size lied about → authenticated end-marker catches it', async () => {
      strip()
      const keep = 8 + C.CHUNK_SIZE + 16
      rewrite((b) => b.subarray(0, keep), true, C.CHUNK_SIZE)
      expect(await code(open())).toBe('INTEGRITY_FAILED')
    })
    it('reordered chunks → INTEGRITY_FAILED', async () => {
      strip()
      const s = C.CHUNK_SIZE + 16
      rewrite((b) => { const o = Buffer.from(b); b.copy(o, 8, 8 + s, 8 + 2 * s); b.copy(o, 8 + s, 8, 8 + s); return o })
      expect(await code(open())).toBe('INTEGRITY_FAILED')
    })
    it('ciphertext swapped with another media\'s valid ciphertext → INTEGRITY_FAILED', async () => {
      strip()
      const other = await send(A, w.alice.id, w.direct.id, rnd(data.length), { ...POLICY, maxViews: null })
      const orow = live(w, 'media', (m) => m.id === other.mediaId)
      rewrite(() => fs.readFileSync(pathOf(orow)))
      expect(await code(open())).toBe('INTEGRITY_FAILED')
    })
    it('WITH the signature intact, every ciphertext tamper (even with recomputed sizes and hash) is refused earlier, by the signature', async () => {
      const base = fs.readFileSync(pathOf(row))
      const variants: Array<[(b: Buffer) => Buffer, string]> = [
        [(b) => { b[500] ^= 1; return b }, 'SIGNATURE_INVALID'],                                   // bit-flip, hash recomputed
        [(b) => b.subarray(0, 8 + C.CHUNK_SIZE + 16), 'DOWNLOAD_INCOMPLETE'],                       // truncation: refused even earlier (length check)
        [(b) => { const o = Buffer.from(b); b.copy(o, 8, 8 + C.CHUNK_SIZE + 16, 8 + 2 * (C.CHUNK_SIZE + 16)); b.copy(o, 8 + C.CHUNK_SIZE + 16, 8, 8 + C.CHUNK_SIZE + 16); return o }, 'SIGNATURE_INVALID'], // reorder
      ]
      for (const [v, expected] of variants) {
        fs.writeFileSync(pathOf(row), base); rewrite(v)
        expect(await code(open())).toBe(expected)
      }
      fs.writeFileSync(pathOf(row), base)
    })
    it('envelope moved from another media (context binding) → INVALID_MEDIA_CONTEXT', async () => {
      const other = await send(A, w.alice.id, w.direct.id, rnd(100), { ...POLICY, maxViews: null })
      const mine = live(w, 'mediaKeyEnvelope', (e) => e.mediaId === mediaId && e.recipientId === w.bob.id)
      const theirs = live(w, 'mediaKeyEnvelope', (e) => e.mediaId === other.mediaId && e.recipientId === w.bob.id)
      Object.assign(mine, { ephemeralPublicKey: theirs.ephemeralPublicKey, salt: theirs.salt, iv: theirs.iv, wrappedKey: theirs.wrappedKey })
      expect(await code(open())).toBe('INVALID_MEDIA_CONTEXT')
    })
    it('modified / malformed envelope → ENVELOPE_INVALID or INVALID_MEDIA_CONTEXT', async () => {
      const mine = live(w, 'mediaKeyEnvelope', (e) => e.mediaId === mediaId && e.recipientId === w.bob.id)
      const orig = { ...mine }
      mine.wrappedKey = 'AAAA'
      expect(await code(open())).toBe('ENVELOPE_INVALID')
      Object.assign(mine, orig)
      const u = C.unb64(mine.wrappedKey); u[3] ^= 1; mine.wrappedKey = C.b64(u)
      expect(await code(open())).toBe('INVALID_MEDIA_CONTEXT')
    })
    it('unsupported envelope version/algorithm → UNSUPPORTED_VERSION', async () => {
      live(w, 'mediaKeyEnvelope', (e) => e.mediaId === mediaId && e.recipientId === w.bob.id).envelopeVersion = 7
      expect(await code(open())).toBe('UNSUPPORTED_VERSION')
    })
  })

  describe('network faults', () => {
    it('retries an interrupted ciphertext download', async () => {
      await A.createIdentity(w.alice.id, RP)
      const bobStore = memoryKeyStore()
      const B0 = new E2eeClient(w.apiFor(w.bob.id), bobStore, memoryTrustStore())
      await B0.createIdentity(w.bob.id, RP)
      const data = rnd(3000)
      const msg = await send(A, w.alice.id, w.direct.id, data, { ...POLICY, maxViews: null })
      let fails = 2 // the connection drops twice mid-download; the client retries the ranged request
      const flaky = w.apiFor(w.bob.id, { wrapFetch: (f) => (async (u, i) => { if (fails-- > 0) throw new TypeError('socket hang up'); return f(u, i) }) as typeof fetch })
      const res = await opn(new E2eeClient(flaky, bobStore, memoryTrustStore()), { userId: w.bob.id, mediaId: msg.mediaId })
      expect(res.bytes).toEqual(data)
      expect(live(w, 'mediaRecipient', (r) => r.recipientId === w.bob.id).viewCount).toBe(1) // retries did not burn extra views
    }, 20000)

    it('persistent network failure surfaces NETWORK; an upload whose response was lost is retried idempotently (no duplicate media)', async () => {
      await A.createIdentity(w.alice.id, RP); await B.createIdentity(w.bob.id, RP)
      const store = memoryKeyStore(); const A0 = new E2eeClient(w.apiFor(w.alice.id), store, memoryTrustStore())
      await A0.rotateIdentity(w.alice.id, PASSWORD, RP)
      const base = w.apiFor(w.alice.id); let lost = true
      const lossy: E2eeApi = { ...base, finalizeE2ee: async (m) => { const r = await base.finalizeE2ee(m); if (lost) { lost = false; throw new Error('network down') } return r } }
      const msg = await new E2eeClient(lossy, store, memoryTrustStore()).secureSend({ userId: w.alice.id, conversationId: w.direct.id, file: { name: 'a.bin', type: '', blob: new Blob([rnd(1500) as BlobPart]) }, policy: POLICY })
      expect(msg.mediaId).toBeTruthy()
      expect(await w.prisma.media.count({})).toBe(1)
      const dead: E2eeApi = { ...base, getMyEnvelopes: async () => { throw new Error('offline') } }
      expect(await code(new E2eeClient(dead, store, memoryTrustStore()).openAndDecrypt({ userId: w.alice.id, mediaId: msg.mediaId }))).toBe('NETWORK')
    }, 20000)
  })

  it('sender without a local private key is blocked (SENDER_KEY_MISSING) rather than silently re-keyed', async () => {
    await A.createIdentity(w.alice.id, RP); await B.createIdentity(w.bob.id, RP)
    const newBrowser = new E2eeClient(w.apiFor(w.alice.id), memoryKeyStore(), memoryTrustStore())
    expect(await code(send(newBrowser, w.alice.id, w.direct.id, rnd(100)))).toBe('SENDER_KEY_MISSING')
    expect(await w.prisma.media.count({})).toBe(0)
  })

  it('key rotation: old media stay readable with the retained old key; new media use the new key', async () => {
    await A.createIdentity(w.alice.id, RP)
    const bobStore = memoryKeyStore(); const B0 = new E2eeClient(w.apiFor(w.bob.id), bobStore, memoryTrustStore())
    await B0.createIdentity(w.bob.id, RP)
    const d1 = rnd(800), d2 = rnd(900)
    const m1 = await send(A, w.alice.id, w.direct.id, d1, { ...POLICY, maxViews: null })
    await B0.rotateIdentity(w.bob.id, PASSWORD, RP)
    await A.acceptContactKeyChange(w.alice.id, w.bob.id) // Bob's key changed: Alice must consciously accept it before sending
    const m2 = await send(A, w.alice.id, w.direct.id, d2, { ...POLICY, maxViews: null })
    expect((await opn(B0, { userId: w.bob.id, mediaId: m1.mediaId })).bytes).toEqual(d1)
    expect((await opn(B0, { userId: w.bob.id, mediaId: m2.mediaId })).bytes).toEqual(d2)
    expect(await code(B0.rotateIdentity(w.bob.id, 'wrong', RP))).toMatch(/SERVER/)
  })

  it('secure link (client side): fragment secret decrypts, wrong secret fails, payload holds no key', async () => {
    await A.createIdentity(w.alice.id, RP); await B.createIdentity(w.bob.id, RP)
    const data = rnd(2500)
    const msg = await send(A, w.alice.id, w.direct.id, data, { ...POLICY, maxViews: null })
    const { linkEnvelope, secretFragment } = await A.createLinkEnvelope({ userId: w.alice.id, mediaId: msg.mediaId })
    // Contract stub of GET /media/link/:token for E2EE media (the real endpoint, token and revocation are tested on PostgreSQL in links.integration.pg.spec.ts)
    const row = live(w, 'media', (m) => m.id === msg.mediaId)
    const payload: any = { media: { id: msg.mediaId, fileSize: Number(row.fileSize), ciphertextSize: Number(row.ciphertextSize), partsRoot: row.ciphertextHash, encryptionVersion: 1 }, linkEnvelope, download: { token: 'dl' } }
    const linkApi: E2eeApi = {
      ...w.apiFor(w.alice.id),
      downloadLinkObject: async (_t, _dl, o) => { await downloadAndDecrypt({ ...o, baseUrl: 'http://svc', objectId: 'x', objectPath: '/x', fetch: serviceFetch(async () => ({ size: Number(row.ciphertextSize), etag: row.ciphertextHash, open: (s, e) => w.xfer.transfer.blobs.openRange(row.storagePath, s, e) })) }) },
    }
    const AL = new E2eeClient(linkApi, memoryKeyStore(), memoryTrustStore())
    expect(JSON.stringify(payload)).not.toContain(secretFragment)
    expect((await AL.decryptFromLink(payload, 'tok', secretFragment)).blob!.size).toBe(data.length)
    expect(new Uint8Array(await (await AL.decryptFromLink(payload, 'tok', secretFragment)).blob!.arrayBuffer())).toEqual(data)
    const wrong = secretFragment.slice(0, -2) + (secretFragment.endsWith('AA') ? 'BB' : 'AA')
    expect(await code(AL.decryptFromLink(payload, 'tok', wrong))).toBe('INVALID_MEDIA_CONTEXT')
    expect(await code(AL.decryptFromLink({ ...payload, media: { ...payload.media, encryptionVersion: 0 } }, 'tok', secretFragment))).toBe('UNSUPPORTED_VERSION')
    // a substituted object (digest differs from the one the server declared) is refused before anything is released
    expect(await code(AL.decryptFromLink({ ...payload, media: { ...payload.media, partsRoot: 'e'.repeat(64) } }, 'tok', secretFragment))).toBe('INTEGRITY_FAILED')
  })

  it('legacy (pre-E2EE, server-key) media can no longer be opened: the buffered legacy path is removed', async () => {
    await A.createIdentity(w.alice.id, RP)
    const id = crypto.randomUUID()
    await w.prisma.media.create({ data: { id, ownerId: w.alice.id, filename: 'l.txt', mimeType: 'text/plain', fileSize: BigInt(13), ciphertextHash: 'h', encryptionAlgorithm: 'AES-256-GCM', nonce: 'x', storagePath: '/tmp/legacy.enc' } })
    await w.prisma.mediaRecipient.create({ data: { mediaId: id, recipientId: w.bob.id } })
    expect(typeof (w.media as any).getAccess).toBe('undefined')
    expect(typeof (w.media as any).upload).toBe('undefined')
    expect(await code(opn(B, { userId: w.bob.id, mediaId: id }))).not.toBe('NO_ERROR')
  })

  // ══════════════════════════════════════════════════════════════════════
  describe('sender authentication, contact verification and key-change detection', () => {
    const pol = { ...POLICY, maxViews: null }
    beforeEach(async () => { await A.createIdentity(w.alice.id, RP); await B.createIdentity(w.bob.id, RP) })

    it('safety numbers are identical on both sides; verification only succeeds with the matching code', async () => {
      const a = await A.getSafetyInfo(w.alice.id, w.bob.id), b = await B.getSafetyInfo(w.bob.id, w.alice.id)
      expect(a.safetyNumber).toBe(b.safetyNumber); expect(a.qrPayload).toBe(b.qrPayload); expect(a.state).toBe('UNVERIFIED')
      expect(await B.verifyContact(w.bob.id, w.alice.id, 'encryptus-verify:v1:wrong')).toBe(false)
      expect((await B.getSafetyInfo(w.bob.id, w.alice.id)).state).toBe('UNVERIFIED')
      expect(await B.verifyContact(w.bob.id, w.alice.id, a.qrPayload)).toBe(true)
      expect((await B.getSafetyInfo(w.bob.id, w.alice.id)).state).toBe('VERIFIED')
    })

    it('the viewer reports the sender status: UNVERIFIED first, VERIFIED after out-of-band verification', async () => {
      const m1 = await send(A, w.alice.id, w.direct.id, rnd(500), pol)
      expect((await opn(B, { userId: w.bob.id, mediaId: m1.mediaId })).sender).toMatchObject({ status: 'UNVERIFIED', userId: w.alice.id })
      await B.verifyContact(w.bob.id, w.alice.id)
      expect((await opn(B, { userId: w.bob.id, mediaId: m1.mediaId })).sender.status).toBe('VERIFIED')
      expect((await opn(A, { userId: w.alice.id, mediaId: m1.mediaId })).sender.status).toBe('SELF')
    })

    it('a malicious server cannot forge or alter authorship: altered manifest, signature, sender key or recipient list are all refused', async () => {
      const eveKey = (await enrollBundle(w, w.eve.id)).key
      const m = await send(A, w.alice.id, w.direct.id, rnd(500), pol)
      const media = live(w, 'media', (x) => x.id === m.mediaId)
      const orig = { manifest: JSON.parse(JSON.stringify(media.signedManifest)), sig: media.senderSignature, keyId: media.senderKeyId }
      const reset = () => { media.signedManifest = JSON.parse(JSON.stringify(orig.manifest)); media.senderSignature = orig.sig; media.senderKeyId = orig.keyId }
      const open = () => opn(B, { userId: w.bob.id, mediaId: m.mediaId })
      expect((await open()).bytes.length).toBe(500)
      media.signedManifest.filename = 'evil.exe'; expect(await code(open())).toBe('SIGNATURE_INVALID'); reset()
      media.signedManifest.senderId = w.eve.id; expect(await code(open())).toBe('SIGNATURE_INVALID'); reset()
      media.signedManifest.recipients = media.signedManifest.recipients.filter((r: any) => r.userId !== w.bob.id); expect(await code(open())).toBe('SIGNATURE_INVALID'); reset()
      const bad = C.unb64(orig.sig); bad[10] ^= 1; media.senderSignature = C.b64(bad); expect(await code(open())).toBe('SIGNATURE_INVALID'); reset()
      media.senderKeyId = eveKey.id; expect(await code(open())).toBe('SIGNATURE_INVALID'); reset()
      media.signedManifest = null; media.senderSignature = null // stripping the signature must not look "verified"
      expect((await open()).sender.status).toBe('UNSIGNED_LEGACY')
      reset(); expect((await open()).sender.status).toBe('UNVERIFIED')
    })

    it('a silently substituted contact key is detected: key-change warning blocks sending until explicitly accepted (verification is reset)', async () => {
      await B.verifyContact(w.bob.id, w.alice.id)
      await send(B, w.bob.id, w.direct.id, rnd(100), pol) // pins Alice's key for Bob
      const evil = await C.generateIdentityBundle()
      const row = live(w, 'userPublicKey', (k) => k.userId === w.alice.id && k.status === 'ACTIVE')
      Object.assign(row, { publicKey: evil.ecdhPublicKey, signingPublicKey: evil.signingPublicKey, fingerprint: await C.bundleFingerprint(evil.ecdhPublicKey, evil.signingPublicKey) })
      expect((await B.getSafetyInfo(w.bob.id, w.alice.id)).state).toBe('CHANGED')
      const err: any = await send(B, w.bob.id, w.direct.id, rnd(100), pol).catch((e) => e)
      expect(err).toMatchObject({ code: 'KEY_CHANGED', data: { peers: [{ userId: w.alice.id }] } })
      expect(await code(B.verifyContact(w.bob.id, w.alice.id))).toBe('KEY_CHANGED')
      await B.acceptContactKeyChange(w.bob.id, w.alice.id)
      expect((await B.getSafetyInfo(w.bob.id, w.alice.id)).state).toBe('UNVERIFIED') // the old verification does not carry over
    })

    it('a legitimate rotation is flagged to peers; old media stay readable and are labelled as signed with an earlier key', async () => {
      const aStore = memoryKeyStore(); const A1 = new E2eeClient(w.apiFor(w.alice.id), aStore, memoryTrustStore())
      // Alice (already enrolled in A) re-enrols in a fresh client via rotation so we hold her keystore
      await A1.rotateIdentity(w.alice.id, PASSWORD, RP)
      const old = await send(B, w.bob.id, w.direct.id, rnd(300), pol)
      const mine = await send(A1, w.alice.id, w.direct.id, rnd(400), pol)
      await opn(B, { userId: w.bob.id, mediaId: mine.mediaId }) // pins Alice's current key
      await A1.rotateIdentity(w.alice.id, PASSWORD, RP)                   // Alice rotates again
      expect((await w.prisma.notification.findMany({ where: { userId: w.bob.id, type: 'KEY_CHANGED' } })).length).toBeGreaterThanOrEqual(1)
      const after = await send(A1, w.alice.id, w.direct.id, rnd(200), pol)
      expect(await code(opn(B, { userId: w.bob.id, mediaId: after.mediaId }))).toBe('KEY_CHANGED') // new key: must be accepted first
      await B.acceptContactKeyChange(w.bob.id, w.alice.id)
      expect((await opn(B, { userId: w.bob.id, mediaId: after.mediaId })).sender.status).toBe('UNVERIFIED')
      expect((await opn(B, { userId: w.bob.id, mediaId: mine.mediaId })).sender.status).toBe('PREVIOUS_KEY')
      expect((await opn(A1, { userId: w.alice.id, mediaId: old.mediaId })).bytes.length).toBe(300) // old media still readable (old key retained)
    })

    it('a legacy key (no signing key) is told to upgrade and cannot send until it does', async () => {
      const store = memoryKeyStore(); const old = new E2eeClient(w.apiFor(w.alice.id), store, memoryTrustStore())
      await old.rotateIdentity(w.alice.id, PASSWORD, RP)
      const k = live(w, 'userPublicKey', (x) => x.userId === w.alice.id && x.status === 'ACTIVE')
      Object.assign(k, { keyFormat: 1, signingPublicKey: null })                         // simulate pre-signing account
      const local = (await store.list(w.alice.id))[0]; await store.put({ ...local, signingKey: null, signingPublicKey: null })
      expect((await old.ensureIdentity(w.alice.id)).status).toBe('UPGRADE_REQUIRED')
      expect(await code(send(old, w.alice.id, w.direct.id, rnd(50), pol))).toBe('KEY_UPGRADE_REQUIRED')
      Object.assign(k, { status: 'ROTATED' })
      await old.rotateIdentity(w.alice.id, PASSWORD, RP).catch(() => {}) // real flow rotates the legacy key; here we just prove the gate
    })
  })

  // ══════════════════════════════════════════════════════════════════════
  describe('key backup and recovery on a second, independent browser profile', () => {
    const pol = { ...POLICY, maxViews: null }
    const profile = (uid: string, store = memoryKeyStore()) => ({ store, c: new E2eeClient(w.apiFor(uid), store, memoryTrustStore()) })

    it('creating a key needs a strong passphrase and uploads ONLY an opaque encrypted blob (no key material, no passphrase)', async () => {
      const p = profile(w.alice.id)
      expect(await code(p.c.createIdentity(w.alice.id, 'short'))).toBe('WEAK_PASSPHRASE')
      expect(await w.prisma.userPublicKey.count({})).toBe(0)
      await p.c.createIdentity(w.alice.id, RP)
      const row = w.prisma.__tables.keyBackup[0]
      expect(row.blob.kdf).toMatchObject({ name: 'argon2id', m: 65536, t: 3, p: 1 })
      const everything = dump(w.prisma)
      expect(everything).not.toContain(RP)
      expect(everything).not.toMatch(/"d":"[A-Za-z0-9_-]{40,}"/) // no private JWK scalar anywhere in the database
    }, 30000)

    it('second browser: missing key is detected, wrong passphrase is refused, correct passphrase restores read AND send ability', async () => {
      const p1 = profile(w.alice.id); await p1.c.createIdentity(w.alice.id, RP)
      const pb = profile(w.bob.id); await pb.c.createIdentity(w.bob.id, RP)
      const toAlice = await send(pb.c, w.bob.id, w.direct.id, rnd(700), pol)         // sent BEFORE profile 2 exists
      const p2 = profile(w.alice.id)                                                  // independent profile: empty IndexedDB
      expect((await p2.c.ensureIdentity(w.alice.id)).status).toBe('KEY_MISSING_LOCALLY')
      expect(await code(opn(p2.c, { userId: w.alice.id, mediaId: toAlice.mediaId }))).toBe('WRONG_PRIVATE_KEY')
      expect(await code(p2.c.createIdentity(w.alice.id, RP))).toMatch(/SERVER/)       // an existing key is never silently replaced
      expect(await code(p2.c.recoverIdentity(w.alice.id, RP + 'x'))).toBe('WRONG_PASSPHRASE')
      expect((await p2.c.ensureIdentity(w.alice.id)).status).toBe('KEY_MISSING_LOCALLY')
      expect((await p2.c.recoverIdentity(w.alice.id, RP)).status).toBe('READY')
      expect((await opn(p2.c, { userId: w.alice.id, mediaId: toAlice.mediaId })).bytes.length).toBe(700)
      const fromP2 = await send(p2.c, w.alice.id, w.direct.id, rnd(300), pol)         // the recovered signing key works
      expect((await opn(pb.c, { userId: w.bob.id, mediaId: fromP2.mediaId })).sender).toMatchObject({ userId: w.alice.id })
      // restored keys are non-extractable too
      expect((await p2.store.list(w.alice.id))[0].privateKey.extractable).toBe(false)
    }, 60000)

    it('rotation carries old keys into the new backup, so a third profile can still read media sent to the OLD key', async () => {
      const p1 = profile(w.alice.id); await p1.c.createIdentity(w.alice.id, RP)
      const pb = profile(w.bob.id); await pb.c.createIdentity(w.bob.id, RP)
      const old = await send(pb.c, w.bob.id, w.direct.id, rnd(250), pol)
      await p1.c.rotateIdentity(w.alice.id, PASSWORD, RP)
      const p3 = profile(w.alice.id)
      expect((await p3.c.recoverIdentity(w.alice.id, RP)).status).toBe('READY')
      expect((await opn(p3.c, { userId: w.alice.id, mediaId: old.mediaId })).bytes.length).toBe(250)
      expect((await p3.store.list(w.alice.id)).length).toBe(2)
    }, 60000)

    it('lost passphrase: starting fresh is explicit, and media sent to the old key becomes permanently unreadable', async () => {
      const p1 = profile(w.alice.id); await p1.c.createIdentity(w.alice.id, RP)
      const pb = profile(w.bob.id); await pb.c.createIdentity(w.bob.id, RP)
      const old = await send(pb.c, w.bob.id, w.direct.id, rnd(250), pol)
      const p2 = profile(w.alice.id)
      expect(await code(p2.c.rotateIdentity(w.alice.id, PASSWORD, 'a brand new passphrase'))).toBe('WRONG_PASSPHRASE') // cannot overwrite silently
      expect((await p2.c.rotateIdentity(w.alice.id, PASSWORD, 'a brand new passphrase', { discardOldBackup: true })).status).toBe('READY')
      expect(await code(opn(p2.c, { userId: w.alice.id, mediaId: old.mediaId }))).toBe('WRONG_PRIVATE_KEY')
      const p3 = profile(w.alice.id)
      expect((await p3.c.recoverIdentity(w.alice.id, 'a brand new passphrase')).status).toBe('READY')
      expect(await code(p3.c.recoverIdentity(w.alice.id, RP))).toBe('WRONG_PASSPHRASE')
    }, 60000)

    it('a malicious server cannot feed a stale, foreign or wrong-key backup', async () => {
      const p1 = profile(w.alice.id); await p1.c.createIdentity(w.alice.id, RP)
      const pb = profile(w.bob.id); await pb.c.createIdentity(w.bob.id, RP)
      const aliceBackup = JSON.parse(JSON.stringify(w.prisma.__tables.keyBackup.find((b: any) => b.userId === w.alice.id).blob))
      // 1) another user's backup served to Alice (bound to the account id) -> cannot be opened
      live(w, 'keyBackup', (b) => b.userId === w.alice.id).blob = JSON.parse(JSON.stringify(w.prisma.__tables.keyBackup.find((b: any) => b.userId === w.bob.id).blob))
      expect(await code(profile(w.alice.id).c.recoverIdentity(w.alice.id, RP))).toBe('WRONG_PASSPHRASE')
      // 2) stale backup after a rotation (does not contain the ACTIVE key) -> refused as a mismatch
      live(w, 'keyBackup', (b) => b.userId === w.alice.id).blob = aliceBackup
      await p1.c.rotateIdentity(w.alice.id, PASSWORD, RP)
      live(w, 'keyBackup', (b) => b.userId === w.alice.id).blob = aliceBackup
      expect(await code(profile(w.alice.id).c.recoverIdentity(w.alice.id, RP))).toBe('BACKUP_MISMATCH')
      // 3) no backup at all
      w.prisma.__tables.keyBackup.length = 0
      expect(await code(profile(w.alice.id).c.recoverIdentity(w.alice.id, RP))).toBe('BACKUP_NOT_FOUND')
    }, 90000)
  })
})
