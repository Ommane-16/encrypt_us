import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { randomUUID } from 'crypto'
import { ForbiddenException, ConflictException, BadRequestException, NotFoundException, UnprocessableEntityException } from '@nestjs/common'
import * as C from '@encryptus/crypto'
import { createHash } from 'crypto'
import { partsDigestRoot } from '@encryptus/transfer'
import { makeWorld, POLICY, dump, enrollBundle } from '../../test/harness'

/** The fake returns copies from find*; mutate the stored row directly to simulate time passing / DB changes. */
const live = (w: any, table: string, pred: (r: any) => boolean) => w.prisma.__tables[table].find(pred)

type W = Awaited<ReturnType<typeof makeWorld>>
type U = { id: string }

async function enroll(w: W, ...users: U[]) {
  const out: Record<string, { kp: any; key: any; signing: CryptoKey }> = {}
  for (const u of users) {
    const e = await enrollBundle(w, u.id)
    out[u.id] = { kp: { privateKeyJwk: e.bundle.ecdhPrivateKeyJwk }, key: e.key, signing: e.signing }
  }
  return out
}

/** Builds a valid upload request the way the web client does (real crypto). */
async function buildUpload(w: W, ids: Record<string, { kp: any; key: any; signing: CryptoKey }>, convId: string, recipients: U[], opts: { policy?: any; bytes?: Uint8Array; mediaId?: string; sender?: U; signedAt?: string } = {}) {
  const mediaId = opts.mediaId ?? randomUUID()
  const bytes = opts.bytes ?? crypto.getRandomValues(new Uint8Array(3000))
  const fek = C.generateFek()
  const ct = await C.encryptFile(bytes, fek, mediaId)
  const envelopes = []
  for (const r of recipients) {
    const w1 = await C.wrapFek(fek, ids[r.id].key.publicKey, C.envelopeContext(mediaId, r.id, ids[r.id].key.id))
    envelopes.push({ recipientId: r.id, recipientKeyId: ids[r.id].key.id, envelopeVersion: 1, algorithm: C.WRAP_ALGORITHM, ephemeralPublicKey: w1.ephemeralPublicKey, salt: w1.salt, iv: w1.iv, wrappedKey: w1.wrapped })
  }
  const sender = opts.sender ?? w.alice
  // Stage the ciphertext as a COMPLETED chunked upload owned by `owner` (real chunk-protocol server), as the browser client would.
  const step = C.CHUNK_SIZE + 16, bounds: Array<[number, number]> = []
  for (let off = 0, end = 8 + step; off < ct.length; off = end, end = Math.min(ct.length, end + step)) bounds.push([off, Math.min(end, ct.length)])
  const partHashes = bounds.map(([a, b]) => createHash('sha256').update(ct.subarray(a, b)).digest('hex'))
  const partsRoot = await partsDigestRoot(partHashes)
  const staged = new Map<string, string>()
  const stage = async (owner: string) => {
    if (staged.has(owner)) return staged.get(owner)!
    const sess = await w.xfer.upl.create(owner, { plaintextSize: bytes.length })
    for (let k = 0; k < bounds.length; k++) await w.xfer.upl.putPart(owner, sess.uploadId, k, (async function* () { yield ct.subarray(bounds[k][0], bounds[k][1]) })(), partHashes[k])
    await w.xfer.upl.complete(owner, sess.uploadId, { partsRoot })
    staged.set(owner, sess.uploadId); return sess.uploadId
  }
  const manifest: C.MediaManifest = {
    mediaId, conversationId: convId, senderId: sender.id, senderKeyId: ids[sender.id].key.id, partsRoot, plaintextSize: bytes.length,
    filename: 'secret.bin', mimeType: 'application/octet-stream', signedAt: opts.signedAt ?? new Date().toISOString(),
    recipients: envelopes.map((e: any) => ({ userId: e.recipientId, keyId: e.recipientKeyId })),
  }
  const meta = {
    mediaId, conversationId: convId, encryptionVersion: 1, fileAlgorithm: C.FILE_ALGORITHM, chunkSize: C.CHUNK_SIZE,
    filename: 'secret.bin', mimeType: 'application/octet-stream', plaintextSize: bytes.length, ciphertextSize: ct.length,
    partsRoot, senderKeyId: manifest.senderKeyId, signedAt: manifest.signedAt, signature: await C.signManifest(manifest, ids[sender.id].signing),
    policy: opts.policy ?? POLICY, envelopes,
  }
  return { mediaId, bytes, fek, ct, meta, manifest, stage, partsRoot, envelopes }
}

type Up = Awaited<ReturnType<typeof buildUpload>>
describe('MediaE2eeService', () => {
  let w: W, ids: Awaited<ReturnType<typeof enroll>>
  beforeEach(async () => {
    w = await makeWorld()
    ids = await enroll(w, w.alice, w.bob, w.carol, w.eve)
  })
  afterEach(async () => { await w.close() })
  /** Drains the streamed ciphertext handle (what the HTTP layer would pipe) into a buffer. */
  const readCt = async (mediaId: string, userId: string, session: string) => {
    const o = await w.e2ee.openCiphertext(mediaId, userId, session)
    const chunks: Buffer[] = []; for await (const c of o.open(0, o.size - 1)) chunks.push(c as Buffer)
    return { buffer: Buffer.concat(chunks), partsRoot: o.etag }
  }
  /** finalize with the upload staged under `owner` (the caller owns the uploaded object, as in production). */
  const fin = async (owner: string, u: Up, meta: any = u.meta) => w.e2ee.finalize(owner, { ...meta, uploadId: await u.stage(owner) })

  describe('upload', () => {
    it('stores ciphertext + envelopes in one go and creates recipient authorization for non-owners only', async () => {
      const u = await buildUpload(w, ids, w.direct.id, [w.alice, w.bob])
      const res = await fin(w.alice.id, u)
      expect(res).toMatchObject({ id: u.mediaId, encryptionVersion: 1, envelopeCount: 2 })
      const m = await w.prisma.media.findUnique({ where: { id: u.mediaId } })
      expect(m.encryptionVersion).toBe(1)
      expect(m.nonce).toBeNull()
      expect(await w.prisma.mediaKeyEnvelope.count({ where: { mediaId: u.mediaId } })).toBe(2)
      expect((await w.prisma.mediaRecipient.findMany({ where: { mediaId: u.mediaId } })).map((r: any) => r.recipientId)).toEqual([w.bob.id])
    })

    it('NEVER stores or accepts a plaintext FEK: legacy key fields are rejected and the DB contains no key bytes', async () => {
      const u = await buildUpload(w, ids, w.direct.id, [w.alice, w.bob])
      for (const f of ['clientKeyMaterial', 'fek', 'keyB64', 'nonce']) {
        await expect(fin(w.alice.id, u, { ...u.meta, [f]: C.b64(u.fek) })).rejects.toThrow(/never be sent/)
      }
      await fin(w.alice.id, u)
      const stored = dump(w.prisma)
      expect(stored).not.toContain(C.b64(u.fek))
      expect(stored).not.toContain(Buffer.from(u.fek).toString('hex'))
    })

    it('rejects uploads that are missing, not the caller\'s, or disagree with the declared size/digest; nothing is stored', async () => {
      const u = await buildUpload(w, ids, w.direct.id, [w.alice, w.bob])
      const code422 = { response: { code: 'INCOMPLETE_UPLOAD' } }
      await expect(w.e2ee.finalize(w.alice.id, { ...u.meta, uploadId: randomUUID() })).rejects.toMatchObject(code422) // no such upload
      const id = await u.stage(w.alice.id)
      await expect(w.e2ee.finalize(w.bob.id, { ...u.meta, uploadId: id })).rejects.toMatchObject(code422) // someone else's upload
      await expect(w.e2ee.finalize(w.alice.id, { ...u.meta, uploadId: id, ciphertextSize: u.ct.length + 1 })).rejects.toMatchObject(code422)
      await expect(w.e2ee.finalize(w.alice.id, { ...u.meta, uploadId: id, plaintextSize: u.meta.plaintextSize + 1 })).rejects.toThrow(UnprocessableEntityException)
      await expect(w.e2ee.finalize(w.alice.id, { ...u.meta, uploadId: id, partsRoot: 'a'.repeat(64) })).rejects.toMatchObject(code422)
      await expect(w.e2ee.finalize(w.alice.id, { ...u.meta, uploadId: id, partsRoot: 'zz' })).rejects.toThrow(BadRequestException)
      await expect(w.e2ee.finalize(w.alice.id, { ...u.meta, uploadId: 'not-a-uuid' })).rejects.toThrow(BadRequestException)
      // The stored object is checked too: a truncated file behind a valid session is refused.
      const fs = await import('fs'); const objPath = w.xfer.objectPath(`objects/${id}.bin`); const orig = fs.readFileSync(objPath)
      fs.writeFileSync(objPath, orig.subarray(0, orig.length - 10))
      await expect(w.e2ee.finalize(w.alice.id, { ...u.meta, uploadId: id })).rejects.toMatchObject(code422)
      fs.writeFileSync(objPath, orig)
      expect(await w.prisma.media.count({})).toBe(0)
      await expect(w.e2ee.finalize(w.alice.id, { ...u.meta, uploadId: id })).resolves.toMatchObject({ id: u.mediaId }) // and the intact one still works
    })

    it('validates envelope format, version and algorithm', async () => {
      const u = await buildUpload(w, ids, w.direct.id, [w.alice, w.bob])
      const bad = (patch: any) => ({ ...u.meta, envelopes: [{ ...u.meta.envelopes[0], ...patch }, u.meta.envelopes[1]] })
      await expect(fin(w.alice.id, u, bad({ envelopeVersion: 2 }))).rejects.toThrow(/Unsupported envelope version/)
      await expect(fin(w.alice.id, u, bad({ algorithm: 'RSA-OAEP' }))).rejects.toThrow(/Unsupported wrap algorithm/)
      await expect(fin(w.alice.id, u, bad({ wrappedKey: 'AAAA' }))).rejects.toThrow(BadRequestException)
      await expect(fin(w.alice.id, u, bad({ recipientId: 'x' }))).rejects.toThrow(BadRequestException)
      await expect(fin(w.alice.id, u, { ...u.meta, encryptionVersion: 2 })).rejects.toThrow(/Unsupported/)
      await expect(fin(w.alice.id, u, { ...u.meta, envelopes: [] })).rejects.toThrow(BadRequestException)
    })

    it('authorization: sender must be a member; recipients must be members (cross-user / cross-org); sender envelope required', async () => {
      const u = await buildUpload(w, ids, w.direct.id, [w.alice, w.bob])
      await expect(fin(w.eve.id, u)).rejects.toThrow(ForbiddenException) // eve is not in the conversation
      const withEve = await buildUpload(w, ids, w.direct.id, [w.alice, w.bob, w.eve])
      await expect(fin(w.alice.id, withEve)).rejects.toThrow(/not a member/)
      const noOwner = await buildUpload(w, ids, w.direct.id, [w.bob])
      await expect(fin(w.alice.id, noOwner)).rejects.toMatchObject({ response: { code: 'OWNER_ENVELOPE_REQUIRED' } })
      const onlyOwner = await buildUpload(w, ids, w.direct.id, [w.alice])
      await expect(fin(w.alice.id, onlyOwner)).rejects.toMatchObject({ response: { code: 'NO_RECIPIENTS' } })
      // cross-conversation: carol is in the group but not the direct chat
      const cross = await buildUpload(w, ids, w.direct.id, [w.alice, w.carol])
      await expect(fin(w.alice.id, cross)).rejects.toThrow(ForbiddenException)
    })

    it('envelope must reference the recipient\'s own ACTIVE key (no key substitution, no stale keys)', async () => {
      const u = await buildUpload(w, ids, w.direct.id, [w.alice, w.bob])
      const swapped = { ...u.meta, envelopes: [u.meta.envelopes[0], { ...u.meta.envelopes[1], recipientKeyId: ids[w.carol.id].key.id }] }
      await expect(fin(w.alice.id, u, swapped)).rejects.toThrow(/unknown key for that recipient/)
      const nb1 = await C.generateIdentityBundle(); await w.keys.rotate(w.bob.id, { publicKey: nb1.ecdhPublicKey, signingPublicKey: nb1.signingPublicKey, currentPassword: 'correct-horse-battery' })
      await expect(fin(w.alice.id, u)).rejects.toMatchObject({ response: { code: 'RECIPIENT_KEY_INACTIVE' } })
    })

    it('policy validation: past/over-long expiry, bad limits', async () => {
      const mk = (policy: any) => buildUpload(w, ids, w.direct.id, [w.alice, w.bob], { policy })
      for (const p of [{ expirationDate: new Date(Date.now() - 1000).toISOString() }, { expirationDate: new Date(Date.now() + 800 * 86400_000).toISOString() }, { maxViews: 0 }, { maxViews: 'x' }, { maxViewingDurationSecs: 1 }, { securityPreset: 'NONE' }]) {
        const u = await mk(p)
        await expect(fin(w.alice.id, u)).rejects.toThrow(BadRequestException)
      }
    })

    it('is retry-safe: same media+ciphertext returns the existing record; a different owner/ciphertext conflicts; no orphan files', async () => {
      const u = await buildUpload(w, ids, w.direct.id, [w.alice, w.bob])
      await fin(w.alice.id, u)
      const retry: any = await fin(w.alice.id, u)
      expect(retry).toMatchObject({ id: u.mediaId, idempotent: true })
      expect(await w.prisma.media.count({})).toBe(1)
      expect(await w.prisma.mediaKeyEnvelope.count({})).toBe(2)
      const other = await buildUpload(w, ids, w.direct.id, [w.alice, w.bob], { mediaId: u.mediaId })
      await expect(fin(w.alice.id, other)).rejects.toMatchObject({ response: { code: 'MEDIA_ID_EXISTS' } })
      const hijack = await buildUpload(w, ids, w.direct.id, [w.alice, w.bob], { mediaId: u.mediaId, sender: w.bob })
      await expect(fin(w.bob.id, hijack)).rejects.toMatchObject({ response: { code: 'MEDIA_ID_EXISTS' } }) // another user cannot take over an existing media id
      await expect(fin(w.bob.id, u, { ...u.meta })).rejects.toMatchObject({ response: { code: 'SENDER_KEY_INACTIVE' } }) // ...nor sign with someone else's key
    })
  })

  describe('envelope retrieval & viewing', () => {
    let u: Awaited<ReturnType<typeof buildUpload>>
    beforeEach(async () => {
      u = await buildUpload(w, ids, w.group.id, [w.alice, w.bob, w.carol])
      await fin(w.alice.id, u)
    })

    it('a recipient receives ONLY their own envelope; others\' envelopes are never exposed', async () => {
      const mine: any = await w.e2ee.getMyEnvelopes(u.mediaId, w.bob.id)
      expect(mine.envelopes).toHaveLength(1)
      expect(mine.envelopes[0]).toMatchObject({ recipientId: w.bob.id, recipientKeyId: ids[w.bob.id].key.id })
      expect(JSON.stringify(mine)).not.toContain(w.carol.id)
      const carolEnv = u.envelopes.find((e: any) => e.recipientId === w.carol.id)!
      expect(JSON.stringify(mine)).not.toContain(carolEnv.wrappedKey)
      const opened: any = await w.e2ee.open(u.mediaId, w.carol.id)
      expect(opened.envelopes).toHaveLength(1)
      expect(opened.envelopes[0].recipientId).toBe(w.carol.id)
      expect(JSON.stringify(opened)).not.toContain('keyMaterial')
    })

    it('IDOR/BOLA: a user with no authorization (and one from another conversation) is denied everywhere', async () => {
      for (const call of [
        () => w.e2ee.getMyEnvelopes(u.mediaId, w.eve.id),
        () => w.e2ee.open(u.mediaId, w.eve.id),
        () => w.e2ee.addEnvelopes(u.mediaId, w.eve.id, { conversationId: w.group.id, envelopes: u.meta.envelopes }),
      ]) await expect(call()).rejects.toThrow(ForbiddenException)
      await expect(w.e2ee.getMyEnvelopes(randomUUID(), w.bob.id)).rejects.toThrow(NotFoundException)
      await expect(w.e2ee.getMyEnvelopes('../etc/passwd', w.bob.id)).rejects.toThrow(BadRequestException)
      await expect(w.e2ee.addEnvelopes(u.mediaId, w.bob.id, { conversationId: w.group.id, envelopes: u.meta.envelopes })).rejects.toThrow(/Only the owner/)
    })

    it('ciphertext is released only for the opener\'s own live session', async () => {
      const s: any = await w.e2ee.open(u.mediaId, w.bob.id)
      const ct = await readCt(u.mediaId, w.bob.id, s.sessionId)
      expect(ct.partsRoot).toBe(s.media.partsRoot)
      expect(Buffer.compare(ct.buffer, Buffer.from(u.ct))).toBe(0)
      await expect(readCt(u.mediaId, w.carol.id, s.sessionId)).rejects.toThrow(/Invalid viewing session/) // stolen session id
      await expect(readCt(u.mediaId, w.bob.id, randomUUID())).rejects.toThrow(ForbiddenException)
      await expect(readCt(u.mediaId, w.bob.id, 'nope')).rejects.toThrow(BadRequestException)
      // retry is allowed and does not consume another view
      await readCt(u.mediaId, w.bob.id, s.sessionId)
      expect((await w.prisma.mediaRecipient.findFirst({ where: { mediaId: u.mediaId, recipientId: w.bob.id } })).viewCount).toBe(1)
    })

    it('session window is enforced server-side', async () => {
      const s: any = await w.e2ee.open(u.mediaId, w.bob.id)
      const row = live(w, 'viewingSession', (r) => r.id === s.sessionId)
      row.startedAt = new Date(Date.now() - 600_000)
      await expect(readCt(u.mediaId, w.bob.id, s.sessionId)).rejects.toThrow(/session expired/)
    })

    it('view limit is enforced by the server, including under concurrent opens', async () => {
      const results = await Promise.allSettled(Array.from({ length: 6 }, () => w.e2ee.open(u.mediaId, w.bob.id)))
      expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1) // maxViews = 1
      const rejected = results.find((r) => r.status === 'rejected') as PromiseRejectedResult
      expect(rejected.reason).toBeInstanceOf(ForbiddenException)
      expect(rejected.reason.message).toMatch(/View limit/)
      await expect(w.e2ee.open(u.mediaId, w.carol.id)).resolves.toBeTruthy() // per-recipient counters
    })

    it('expired media is refused for envelope, open and ciphertext', async () => {
      const s: any = await w.e2ee.open(u.mediaId, w.bob.id)
      const pol = live(w, 'accessPolicy', (r) => r.mediaId === u.mediaId)
      pol.expirationDate = new Date(Date.now() - 1000)
      await expect(w.e2ee.getMyEnvelopes(u.mediaId, w.carol.id)).rejects.toThrow(/expired/)
      await expect(w.e2ee.open(u.mediaId, w.carol.id)).rejects.toThrow(/expired/)
      await expect(readCt(u.mediaId, w.bob.id, s.sessionId)).rejects.toThrow(/expired/)
    })

    it('revoking a recipient stops envelope, open and ciphertext for them only; audit records remain', async () => {
      const s: any = await w.e2ee.open(u.mediaId, w.bob.id)
      await w.media.revoke(u.mediaId, w.alice.id, w.bob.id)
      await expect(w.e2ee.getMyEnvelopes(u.mediaId, w.bob.id)).rejects.toThrow(/revoked/)
      await expect(w.e2ee.open(u.mediaId, w.bob.id)).rejects.toThrow(/revoked/)
      await expect(readCt(u.mediaId, w.bob.id, s.sessionId)).rejects.toThrow(/revoked/)
      await expect(w.e2ee.open(u.mediaId, w.carol.id)).resolves.toBeTruthy()
      expect((await w.prisma.mediaKeyEnvelope.findMany({ where: { mediaId: u.mediaId, recipientId: w.bob.id } }))[0].status).toBe('REVOKED')
      const events = (await w.prisma.auditLog.findMany({ where: { mediaId: u.mediaId } })).map((e: any) => e.eventType)
      expect(events).toEqual(expect.arrayContaining(['MEDIA_UPLOADED', 'MEDIA_VIEWED', 'MEDIA_REVOKED']))
    })

    it('global revoke blocks every recipient but the owner can still open', async () => {
      await w.media.revoke(u.mediaId, w.alice.id)
      for (const r of [w.bob, w.carol]) await expect(w.e2ee.open(u.mediaId, r.id)).rejects.toThrow(/revoked/)
      await expect(w.e2ee.getMyEnvelopes(u.mediaId, w.alice.id)).resolves.toBeTruthy()
    })

    it('revoked recipient KEY: its envelopes are no longer served even though access was not revoked', async () => {
      await w.keys.revoke(w.bob.id, ids[w.bob.id].key.id, { currentPassword: 'correct-horse-battery' })
      await expect(w.e2ee.getMyEnvelopes(u.mediaId, w.bob.id)).rejects.toMatchObject({ response: { code: 'ENVELOPE_MISSING' } })
    })

    it('rotated key: old envelope stays usable until the sender re-wraps for the new key', async () => {
      const k2 = await C.generateIdentityBundle()
      const newKey: any = await w.keys.rotate(w.bob.id, { publicKey: k2.ecdhPublicKey, signingPublicKey: k2.signingPublicKey, currentPassword: 'correct-horse-battery' })
      const before: any = await w.e2ee.getMyEnvelopes(u.mediaId, w.bob.id)
      expect(before.envelopes.map((e: any) => e.recipientKeyId)).toEqual([ids[w.bob.id].key.id])
      const w2 = await C.wrapFek(u.fek, newKey.publicKey, C.envelopeContext(u.mediaId, w.bob.id, newKey.id))
      const add = { recipientId: w.bob.id, recipientKeyId: newKey.id, envelopeVersion: 1, algorithm: C.WRAP_ALGORITHM, ephemeralPublicKey: w2.ephemeralPublicKey, salt: w2.salt, iv: w2.iv, wrappedKey: w2.wrapped }
      await w.e2ee.addEnvelopes(u.mediaId, w.alice.id, { conversationId: w.group.id, envelopes: [add] })
      const after: any = await w.e2ee.getMyEnvelopes(u.mediaId, w.bob.id)
      expect(after.envelopes).toHaveLength(2)
    })

    it('addEnvelopes: identical retry is a no-op, a different envelope for the same key conflicts, re-grant after revoke works', async () => {
      const bobEnv = u.meta.envelopes.find((e: any) => e.recipientId === w.bob.id)!
      const r1: any = await w.e2ee.addEnvelopes(u.mediaId, w.alice.id, { conversationId: w.group.id, envelopes: [bobEnv] })
      expect(r1.results[0].result).toBe('unchanged')
      const w2 = await C.wrapFek(u.fek, ids[w.bob.id].key.publicKey, C.envelopeContext(u.mediaId, w.bob.id, ids[w.bob.id].key.id))
      const different = { ...bobEnv, ephemeralPublicKey: w2.ephemeralPublicKey, salt: w2.salt, iv: w2.iv, wrappedKey: w2.wrapped }
      await expect(w.e2ee.addEnvelopes(u.mediaId, w.alice.id, { conversationId: w.group.id, envelopes: [different] })).rejects.toMatchObject({ response: { code: 'ENVELOPE_EXISTS' } })
      await w.media.revoke(u.mediaId, w.alice.id, w.bob.id)
      const r2: any = await w.e2ee.addEnvelopes(u.mediaId, w.alice.id, { conversationId: w.group.id, envelopes: [different] })
      expect(r2.results[0].result).toBe('regranted')
      await expect(w.e2ee.open(u.mediaId, w.bob.id)).resolves.toBeTruthy()
      await w.conv.sendMessage(w.group.id, w.alice.id, 'SECURE_MEDIA', undefined, u.mediaId)
      await expect(w.e2ee.addEnvelopes(u.mediaId, w.alice.id, { conversationId: w.direct.id, envelopes: [bobEnv] })).rejects.toThrow(/different conversation/)
    })

    it('legacy media is refused by the E2EE endpoints, and the legacy server-key path no longer exists', async () => {
      const legacy = await w.prisma.media.create({ data: { id: randomUUID(), ownerId: w.alice.id, filename: 'l', mimeType: 'x/y', fileSize: BigInt(1), ciphertextHash: 'h', encryptionAlgorithm: 'AES-256-GCM', storagePath: '/nope' } })
      await w.prisma.mediaRecipient.create({ data: { mediaId: legacy.id, recipientId: w.bob.id } })
      await expect(w.e2ee.open(legacy.id, w.bob.id)).rejects.toMatchObject({ response: { code: 'LEGACY_MEDIA' } })
      expect((w.media as any).getAccess).toBeUndefined() // no server-held-key access path remains
    })
  })

  describe('message attachment (ConversationsService)', () => {
    it('does NOT auto-grant by membership: only enveloped recipients can open; members without an envelope cannot', async () => {
      const u = await buildUpload(w, ids, w.group.id, [w.alice, w.bob]) // carol is a member but gets no envelope
      await fin(w.alice.id, u)
      await w.conv.sendMessage(w.group.id, w.alice.id, 'SECURE_MEDIA', undefined, u.mediaId)
      await expect(w.e2ee.open(u.mediaId, w.bob.id)).resolves.toBeTruthy()
      await expect(w.e2ee.open(u.mediaId, w.carol.id)).rejects.toThrow(ForbiddenException)
      expect(await w.prisma.mediaRecipient.count({ where: { mediaId: u.mediaId, recipientId: w.carol.id } })).toBe(0)
    })
    it('refuses to attach E2EE media to a conversation containing people outside its envelope set, or to someone else\'s media', async () => {
      const u = await buildUpload(w, ids, w.group.id, [w.alice, w.bob, w.carol])
      await fin(w.alice.id, u)
      await expect(w.conv.sendMessage(w.direct.id, w.alice.id, 'SECURE_MEDIA', undefined, u.mediaId)).rejects.toThrow(/outside this conversation/)
      await expect(w.conv.sendMessage(w.group.id, w.bob.id, 'SECURE_MEDIA', undefined, u.mediaId)).rejects.toThrow(/only attach media that you own/)
    })
  })

  // Secure-link server behaviour (E2EE link envelope required, owner-only creation, no key in payload, one-view limit)
  // is covered against real PostgreSQL in src/media/links.pg.spec.ts.

  describe('sender authentication (signed manifest)', () => {
    const up = async (u: any, over: any = {}, from: any = u) => w.e2ee.finalize(w.alice.id, { ...u.meta, ...over, uploadId: await from.stage(w.alice.id) })
    let u: Awaited<ReturnType<typeof buildUpload>>
    beforeEach(async () => { u = await buildUpload(w, ids, w.direct.id, [w.alice, w.bob]) })

    it('stores the verbatim signed manifest + signature, and open() returns them with the sender\'s PUBLIC key bundle only', async () => {
      await up(u)
      const m = await w.prisma.media.findUnique({ where: { id: u.mediaId } })
      expect(m.senderKeyId).toBe(ids[w.alice.id].key.id); expect(m.senderSignature).toBe(u.meta.signature); expect(m.signedManifest).toEqual(u.manifest)
      const o: any = await w.e2ee.open(u.mediaId, w.bob.id)
      expect(o.signature).toEqual({ signature: u.meta.signature, manifest: u.manifest })
      expect(o.senderKey).toMatchObject({ id: ids[w.alice.id].key.id, userId: w.alice.id, keyFormat: 2, signingPublicKey: ids[w.alice.id].key.signingPublicKey })
      expect(JSON.stringify(o.senderKey)).not.toMatch(/private|jwk|"d"/i)
      expect(await C.verifyManifest(o.signature.manifest, o.signature.signature, o.senderKey.signingPublicKey)).toBe(true)
    })
    it('rejects missing, malformed, forged and wrong-key signatures; nothing is stored', async () => {
      for (const sig of [undefined, '', 'AAAA', C.b64(new Uint8Array(64)), C.b64(new Uint8Array(65))]) {
        await expect(up(u, { signature: sig })).rejects.toMatchObject({ response: { code: 'SIGNATURE_INVALID' } })
      }
      const bobSigned = await buildUpload(w, ids, w.direct.id, [w.alice, w.bob], { sender: w.bob, mediaId: u.mediaId })
      await expect(up(u, { signature: bobSigned.meta.signature })).rejects.toMatchObject({ response: { code: 'SIGNATURE_INVALID' } }) // Bob's signature on Alice's upload
      expect(await w.prisma.media.count({})).toBe(0)
    })
    it('every signed field is enforced: tampering with any metadata after signing is refused', async () => {
      const other = C.b64(crypto.getRandomValues(new Uint8Array(1))) // placeholder to keep types simple
      void other
      await expect(up(u, { filename: 'other.bin' })).rejects.toMatchObject({ response: { code: 'SIGNATURE_INVALID' } })
      await expect(up(u, { mimeType: 'video/mp4' })).rejects.toMatchObject({ response: { code: 'SIGNATURE_INVALID' } })
      await expect(up(u, { signedAt: new Date(Date.now() + 1000).toISOString() })).rejects.toMatchObject({ response: { code: 'SIGNATURE_INVALID' } })
      await expect(up(u, { conversationId: w.group.id })).rejects.toThrow() // different recipients/conversation
      const swapped = await buildUpload(w, ids, w.direct.id, [w.alice, w.bob])
      await expect(up(u, {}, swapped)).rejects.toThrow() // someone swaps in different ciphertext (size/hash/signature all disagree)
      expect(await w.prisma.media.count({})).toBe(0)
    })
    it('a signature cannot be replayed for another media id or another recipient set', async () => {
      const again = await buildUpload(w, ids, w.direct.id, [w.alice, w.bob])
      await expect(up(again, { signature: u.meta.signature })).rejects.toMatchObject({ response: { code: 'SIGNATURE_INVALID' } })
      const group = await buildUpload(w, ids, w.group.id, [w.alice, w.bob, w.carol])
      await expect(fin(w.alice.id, group, { ...group.meta, signature: u.meta.signature })).rejects.toMatchObject({ response: { code: 'SIGNATURE_INVALID' } })
    })
    it('signedAt must be a fresh ISO timestamp (no backdating or far-future signatures)', async () => {
      for (const t of [new Date(Date.now() - 3600_000).toISOString(), new Date(Date.now() + 3600_000).toISOString()]) {
        const x = await buildUpload(w, ids, w.direct.id, [w.alice, w.bob], { signedAt: t })
        await expect(fin(w.alice.id, x)).rejects.toThrow(/signedAt/)
      }
      await expect(up(u, { signedAt: 'yesterday' })).rejects.toThrow(/signedAt/)
    })
    it('a legacy (format 1, unsigned) key cannot send: KEY_UPGRADE_REQUIRED; a rotated/inactive key id is refused', async () => {
      const eveKey = w.prisma.__tables.userPublicKey.find((k: any) => k.userId === w.eve.id)
      Object.assign(eveKey, { keyFormat: 1, signingPublicKey: null }) // Eve's account predates sender signing
      await w.prisma.conversationMember.create({ data: { conversationId: w.direct.id, userId: w.eve.id } })
      const legacySend = await buildUpload(w, ids, w.direct.id, [w.alice, w.bob, w.eve], { sender: w.eve })
      await expect(fin(w.eve.id, legacySend)).rejects.toMatchObject({ response: { code: 'KEY_UPGRADE_REQUIRED' } })
      expect(await w.prisma.media.count({})).toBe(0)
      const old = ids[w.alice.id].key.id
      const nb2 = await C.generateIdentityBundle()
      await w.keys.rotate(w.alice.id, { publicKey: nb2.ecdhPublicKey, signingPublicKey: nb2.signingPublicKey, currentPassword: 'correct-horse-battery' })
      await expect(up(u, { senderKeyId: old })).rejects.toMatchObject({ response: { code: 'RECIPIENT_KEY_INACTIVE' } }) // the sender's own envelope uses the retired key
    })
    it('filename must already be sanitised and mimeType well-formed (values are stored verbatim so signatures stay valid)', async () => {
      await expect(up(u, { filename: '../../etc/passwd' })).rejects.toThrow(/sanitised/)
      await expect(up(u, { filename: 'my file.bin' })).rejects.toThrow(/sanitised/)
      await expect(up(u, { mimeType: 'text/html; charset=x' })).rejects.toThrow(/mimeType/)
      await expect(up(u, { senderKeyId: 'nope' })).rejects.toThrow(BadRequestException)
    })
  })
})
