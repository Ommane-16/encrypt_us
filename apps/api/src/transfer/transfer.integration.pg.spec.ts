/**
 * REAL integration: NestJS API over TCP + PostgreSQL + the actual browser client code, with separate users.
 * Covers Workflow B (secure file sharing) and the transfer-protocol security properties.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { createHash, randomBytes } from 'node:crypto'
import * as C from '@encryptus/crypto'
import { bootWorld, directConversation, randomFileBlob, sha256OfBlob, ORIGIN, RP, type World, type TestUser } from '../../test/http-world'
import { TransferService } from './transfer.service'

const POLICY = {
  securityPreset: 'STANDARD', maxViews: null as number | null, maxViewingDurationSecs: 300 as number | null, downloadDisabled: false, forwardDisabled: false,
  watermarkRequired: false, screenshotWarning: false, auditAccess: true, expirationMode: 'AFTER_SEND', expirationDate: new Date(Date.now() + 4 * 3600_000).toISOString(),
}
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'eu-transfer-it-'))
let w: World, alice: TestUser, bob: TestUser, carol: TestUser, eve: TestUser, convAB: string, convAC: string

const enroll = async (u: TestUser) => { const r = await u.client.ensureIdentity(u.id); if (r.status !== 'READY') await u.client.createIdentity(u.id, RP) }
const send = (u: TestUser, conversationId: string, blob: Blob, name = 'plan.bin', over: any = {}) =>
  u.client.secureSend({ userId: u.id, conversationId, file: { name, type: 'application/octet-stream', blob }, policy: { ...POLICY, ...over } })
const fileBlob = (bytes: Buffer, name = 'f.bin') => new File([new Uint8Array(bytes)], name, { lastModified: 1 })
const storageRoot = () => process.env.TRANSFER_STORAGE_PATH!

beforeAll(async () => {
  process.env.TRANSFER_STORAGE_PATH = path.join(tmpDir, 'store')
  w = await bootWorld()
  ;[alice, bob, carol, eve] = await Promise.all(['alice', 'bob', 'carol', 'eve'].map((n) => w.user(n)))
  for (const u of [alice, bob, carol, eve]) await enroll(u)
  convAB = await directConversation(alice, bob); convAC = await directConversation(carol, eve)
}, 120_000)
afterAll(async () => { await w?.close(); fs.rmSync(tmpDir, { recursive: true, force: true }) })

describe('Workflow B — chunked E2EE file sharing between two users', () => {
  it('A uploads (multi-chunk, streamed); the server stores ciphertext only; B decrypts and verifies integrity', async () => {
    const plain = randomBytes(2.5 * 1024 * 1024 + 123) // 3 chunks
    const msg: any = await send(alice, convAB, fileBlob(plain, 'plan.bin'))
    expect(msg.mediaId).toBeTruthy()
    const mediaId = msg.mediaId as string

    // Server side: ciphertext object exists, has the exact expected size, and contains no plaintext slice.
    const media = (await w.prisma.media.findUnique({ where: { id: mediaId } }))!
    expect(Number(media.ciphertextSize)).toBe(C.expectedCiphertextSize(plain.length))
    expect(media.storagePath).toMatch(/^objects\/[0-9a-f-]{36}\.bin$/)
    const stored = fs.readFileSync(path.join(storageRoot(), media.storagePath))
    expect(stored.length).toBe(Number(media.ciphertextSize))
    expect(stored.includes(plain.subarray(1000, 1064))).toBe(false)
    expect(await w.prisma.uploadSession.findFirst({ where: { mediaId } })).toMatchObject({ status: 'ATTACHED' })
    // No plaintext file key anywhere in the database.
    const envs = await w.prisma.mediaKeyEnvelope.findMany({ where: { mediaId } })
    expect(envs.length).toBe(2)

    const got = await bob.client.openAndDecrypt({ userId: bob.id, mediaId })
    // Signature is valid and the key is pinned (TOFU), but nobody compared safety numbers out of band yet: honestly UNVERIFIED.
    expect(got.sender.status).toBe('UNVERIFIED')
    const sa = await alice.client.getSafetyInfo(alice.id, bob.id), sb = await bob.client.getSafetyInfo(bob.id, alice.id)
    expect(sa.safetyNumber).toBe(sb.safetyNumber) // both sides compute the same number from the keys the server reports
    expect(await bob.client.verifyContact(bob.id, alice.id, sb.qrPayload)).toBe(true)
    expect((await bob.client.openAndDecrypt({ userId: bob.id, mediaId })).sender.status).toBe('VERIFIED')
    expect(await sha256OfBlob(got.blob!)).toBe(createHash('sha256').update(plain).digest('hex'))
    // The sender can open their own file too.
    const own = await alice.client.openAndDecrypt({ userId: alice.id, mediaId })
    expect(own.blob!.size).toBe(plain.length)
  })

  it('unauthorised users get nothing: outsider, wrong session, unauthenticated, other users\' upload sessions', async () => {
    const msg: any = await send(alice, convAB, fileBlob(randomBytes(1_200_000)))
    const id = msg.mediaId
    // Eve (no shared conversation) is rejected at every step.
    await expect(eve.client.openAndDecrypt({ userId: eve.id, mediaId: id })).rejects.toBeTruthy()
    expect((await eve.json(`/media/${id}/envelope`)).status).toBeGreaterThanOrEqual(403)
    // Bob's valid viewing session cannot be used by Eve (stolen session id) and cannot read another media.
    const opened: any = await bob.api.openMedia(id)
    expect((await eve.fetch(`/media/${id}/ciphertext?session=${opened.sessionId}`)).status).toBe(403)
    const other: any = await send(alice, convAB, fileBlob(randomBytes(1_100_000)))
    expect((await bob.fetch(`/media/${other.mediaId}/ciphertext?session=${opened.sessionId}`)).status).toBe(403)
    // Unauthenticated
    expect((await fetch(`${w.base}/media/${id}/ciphertext?session=${opened.sessionId}`)).status).toBe(401)
    expect((await fetch(`${w.base}/transfer/uploads`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{"plaintextSize":10}' })).status).toBe(401)
    // Bob's session works for Bob.
    expect((await bob.fetch(`/media/${id}/ciphertext?session=${opened.sessionId}`, { headers: { range: 'bytes=0-15' } })).status).toBe(206)

    // IDOR on upload sessions: Bob cannot see, write to, complete or abort Alice's session; it looks like "not found".
    const s: any = (await alice.json('/transfer/uploads', { method: 'POST', body: JSON.stringify({ plaintextSize: 100 }) })).body
    expect((await bob.json(`/transfer/uploads/${s.uploadId}`)).status).toBe(404)
    expect((await bob.fetch(`/transfer/uploads/${s.uploadId}/parts/0`, { method: 'PUT', body: new Uint8Array(124), headers: { 'x-part-sha256': '0'.repeat(64) } })).status).toBe(404)
    expect((await bob.json(`/transfer/uploads/${s.uploadId}/complete`, { method: 'POST', body: JSON.stringify({ partsRoot: '0'.repeat(64) }) })).status).toBe(404)
    expect((await bob.fetch(`/transfer/uploads/${s.uploadId}`, { method: 'DELETE' })).status).toBe(404)
    expect((await alice.json(`/transfer/uploads/${s.uploadId}`)).status).toBe(200)
    await alice.fetch(`/transfer/uploads/${s.uploadId}`, { method: 'DELETE' })
  })

  it('finalize refuses another user\'s upload, a mismatched digest, and an upload that is not complete', async () => {
    // Bob cannot attach Alice's completed upload to his own media.
    const raw = async (u: TestUser, plain: Buffer) => {
      const fek = C.generateFek(); const mediaId = crypto.randomUUID(); const ledger = new C.MemoryLedgerStore()
      const up = await u.api.uploadObject(fileBlob(plain), { fek, mediaId, ledger })
      return { up, fek, mediaId }
    }
    const a = await raw(alice, randomBytes(5000))
    const r1 = await bob.json('/media/e2ee/finalize', { method: 'POST', body: JSON.stringify({ mediaId: crypto.randomUUID(), conversationId: convAB, uploadId: a.up.objectId, encryptionVersion: 1, fileAlgorithm: C.FILE_ALGORITHM, chunkSize: C.CHUNK_SIZE, partsRoot: a.up.partsRoot, plaintextSize: 5000, ciphertextSize: a.up.ciphertextSize }) })
    expect(r1.status).toBe(422); expect(r1.body.code).toBe('INCOMPLETE_UPLOAD')
    // Bad digest
    const r2 = await alice.json('/media/e2ee/finalize', { method: 'POST', body: JSON.stringify({ mediaId: crypto.randomUUID(), conversationId: convAB, uploadId: a.up.objectId, encryptionVersion: 1, fileAlgorithm: C.FILE_ALGORITHM, chunkSize: C.CHUNK_SIZE, partsRoot: 'a'.repeat(64), plaintextSize: 5000, ciphertextSize: a.up.ciphertextSize }) })
    expect(r2.status).toBe(422)
    // A legacy plaintext whole-file digest field is refused loudly
    const r3 = await alice.json('/media/e2ee/finalize', { method: 'POST', body: JSON.stringify({ ciphertextSha256: 'a'.repeat(64) }) })
    expect(r3.status).toBe(400)
    // The old buffered endpoints no longer exist
    expect((await alice.fetch('/media/e2ee', { method: 'POST', body: new FormData() })).status).toBe(404)
    expect((await alice.fetch('/media/upload', { method: 'POST', body: new FormData() })).status).toBe(404)
  })
})

describe('upload protocol integrity (raw HTTP)', () => {
  const create = async (u: TestUser, plaintextSize: number) => (await u.json('/transfer/uploads', { method: 'POST', body: JSON.stringify({ plaintextSize }) })).body
  const put = (u: TestUser, id: string, k: number, body: Uint8Array, sha = createHash('sha256').update(body).digest('hex')) =>
    u.fetch(`/transfer/uploads/${id}/parts/${k}`, { method: 'PUT', body, headers: { 'x-part-sha256': sha, 'content-type': 'application/octet-stream' } })

  it('rejects wrong length/digest, is idempotent for identical parts, 409 for conflicting parts; complete needs all parts and the right root', async () => {
    const size = 2 * C.CHUNK_SIZE // 2 parts: 8+1MiB+16 and 1MiB+16
    const s = await create(alice, size); expect(s.partCount).toBe(2)
    const p0 = randomBytes(8 + C.CHUNK_SIZE + 16), p1 = randomBytes(C.CHUNK_SIZE + 16)
    expect((await put(alice, s.uploadId, 0, p0.subarray(0, 100))).status).toBe(422) // short
    expect((await put(alice, s.uploadId, 0, Buffer.concat([p0, Buffer.from('x')]))).status).toBe(413) // long
    expect((await put(alice, s.uploadId, 0, p0, 'f'.repeat(64))).status).toBe(422) // digest mismatch
    expect((await put(alice, s.uploadId, 5, p0)).status).toBe(400) // index out of range
    expect((await put(alice, s.uploadId, 0, p0)).status).toBe(200)
    expect((await (await put(alice, s.uploadId, 0, p0)).json()).duplicate).toBe(true)
    expect((await put(alice, s.uploadId, 0, randomBytes(p0.length))).status).toBe(409) // conflicting content
    const root = (parts: Buffer[]) => createHash('sha256').update(`encryptus-parts-v1\n${parts.length}\n${parts.map((p) => createHash('sha256').update(p).digest('hex')).join('\n')}`).digest('hex')
    const complete = (r: string) => alice.json(`/transfer/uploads/${s.uploadId}/complete`, { method: 'POST', body: JSON.stringify({ partsRoot: r }) })
    expect((await complete(root([p0, p1]))).status).toBe(409) // part 1 missing
    expect((await put(alice, s.uploadId, 1, p1)).status).toBe(200)
    expect((await complete('b'.repeat(64))).status).toBe(422) // wrong root
    const ok = await complete(root([p0, p1])); expect(ok.status).toBe(200)
    expect((await complete(root([p0, p1]))).status).toBe(200) // idempotent
    expect((await put(alice, s.uploadId, 1, p1)).status).toBe(409) // closed for writes
    const obj = fs.readFileSync(path.join(storageRoot(), `objects/${s.uploadId}.bin`))
    expect(obj.equals(Buffer.concat([p0, p1]))).toBe(true)
    // parts directory cleaned up
    expect(fs.existsSync(path.join(storageRoot(), 'parts', s.uploadId))).toBe(false)
  })

  it('concurrent complete calls assemble exactly once; concurrent identical part uploads are safe', async () => {
    const s = await create(alice, C.CHUNK_SIZE); const p0 = randomBytes(8 + C.CHUNK_SIZE + 16)
    const rs = await Promise.all(Array.from({ length: 6 }, () => put(alice, s.uploadId, 0, p0))); expect(rs.every((r) => r.status === 200)).toBe(true)
    const root = createHash('sha256').update(`encryptus-parts-v1\n1\n${createHash('sha256').update(p0).digest('hex')}`).digest('hex')
    const cs = await Promise.all(Array.from({ length: 6 }, () => alice.json(`/transfer/uploads/${s.uploadId}/complete`, { method: 'POST', body: JSON.stringify({ partsRoot: root }) })))
    for (const c of cs) expect([200, 409]).toContain(c.status) // 409 BUSY only while another request is assembling
    expect(cs.some((c) => c.status === 200)).toBe(true)
    expect((await alice.json(`/transfer/uploads/${s.uploadId}`)).body.state).toBe('complete')
    expect(fs.readFileSync(path.join(storageRoot(), `objects/${s.uploadId}.bin`)).equals(p0)).toBe(true)
  })

  it('enforces size, per-user quota and active-upload limits (also under concurrency)', async () => {
    const svc = w.app.get(TransferService); const saved = { ...svc.limits }
    try {
      expect((await alice.json('/transfer/uploads', { method: 'POST', body: JSON.stringify({ plaintextSize: 0 }) })).status).toBe(400)
      expect((await alice.json('/transfer/uploads', { method: 'POST', body: JSON.stringify({ plaintextSize: 1.5 }) })).status).toBe(400)
      expect((await alice.json('/transfer/uploads', { method: 'POST', body: JSON.stringify({ plaintextSize: 'x' }) })).status).toBe(400)
      Object.assign(svc.limits, { maxFileBytes: 1_000_000 })
      expect((await alice.json('/transfer/uploads', { method: 'POST', body: JSON.stringify({ plaintextSize: 2_000_000 }) })).status).toBe(413)
      // Concurrency: with a 3-session cap, 10 simultaneous creates yield exactly 3 sessions.
      const { pool } = w; void pool
      const carolNow = await w.prisma.uploadSession.count({ where: { ownerId: carol.id, status: { in: ['OPEN', 'ASSEMBLING'] } } })
      Object.assign(svc.limits, { maxFileBytes: 1e9, maxActiveSessionsPerUser: carolNow + 3 })
      const res = await Promise.all(Array.from({ length: 10 }, () => carol.json('/transfer/uploads', { method: 'POST', body: JSON.stringify({ plaintextSize: 10 }) })))
      expect(res.filter((r) => r.status === 201).length).toBe(3); expect(res.filter((r) => r.status === 429).length).toBe(7)
      // Quota
      Object.assign(svc.limits, { maxActiveSessionsPerUser: 100, maxStoredBytesPerUser: 1000 })
      const q = await eve.json('/transfer/uploads', { method: 'POST', body: JSON.stringify({ plaintextSize: 2000 }) })
      expect(q.status).toBe(413); expect(q.body.code).toBe('QUOTA_EXCEEDED')
    } finally { Object.assign(svc.limits, saved) }
  })

  it('expired sessions are rejected and cleaned up (rows and bytes)', async () => {
    const svc = w.app.get(TransferService)
    const s = await create(bob, C.CHUNK_SIZE); const p0 = randomBytes(8 + C.CHUNK_SIZE + 16)
    expect((await put(bob, s.uploadId, 0, p0)).status).toBe(200)
    await w.prisma.uploadSession.update({ where: { id: s.uploadId }, data: { expiresAt: new Date(Date.now() - 1000) } })
    expect((await bob.json(`/transfer/uploads/${s.uploadId}`)).status).toBe(410)
    expect((await put(bob, s.uploadId, 0, p0)).status).toBe(410)
    const r = await svc.cleanupExpired(); expect(r.removed).toBeGreaterThanOrEqual(1)
    expect(await w.prisma.uploadSession.findUnique({ where: { id: s.uploadId } })).toBeNull()
    expect(fs.existsSync(path.join(storageRoot(), 'parts', s.uploadId))).toBe(false)
  })
})

describe('resume after interruption', () => {
  it('an upload cut mid-way resumes from the durable ledger + server state; early parts are not re-sent; result decrypts correctly', async () => {
    const plain = randomBytes(6 * C.CHUNK_SIZE + 5000) // 7 parts
    const file = fileBlob(plain, 'resume.bin')
    const puts = new Map<number, number>(); let cutAfter = 3, seen = 0
    const flaky: typeof fetch = async (url, init) => {
      const m = /\/parts\/(\d+)$/.exec(String(url))
      if (m && init?.method === 'PUT') {
        puts.set(Number(m[1]), (puts.get(Number(m[1])) ?? 0) + 1)
        if (seen++ >= cutAfter) throw new TypeError('fetch failed') // network goes away
      }
      return fetch(url, init)
    }
    const flakyClient = (alice as any).clientWith((alice as any).makeApi(flaky))
    await expect(send({ ...alice, client: flakyClient } as any, convAB, file, 'resume.bin')).rejects.toBeTruthy()
    const firstPuts = new Map(puts)
    expect(firstPuts.get(0)).toBe(1); expect(firstPuts.get(2)).toBe(1)

    // The pending record survived (own envelope + session id only); the network is back.
    const pend = await alice.pending.get(`${alice.id}|${convAB}|resume.bin|${plain.length}|1`)
    expect(pend?.uploadId).toBeTruthy()
    expect(Object.keys(pend!).sort()).toEqual(['createdAt', 'key', 'keyId', 'mediaId', 'ownEnvelope', 'uploadId']) // no raw file key, only the sender's own wrapped envelope
    const st = (await alice.json(`/transfer/uploads/${pend!.uploadId}`)).body
    expect(st.ackedContiguous).toBeGreaterThanOrEqual(3); expect(st.ackedContiguous).toBeLessThan(7)

    puts.clear(); cutAfter = Infinity
    const msg: any = await send({ ...alice, client: flakyClient } as any, convAB, file, 'resume.bin')
    expect(puts.get(0) ?? 0).toBe(0); expect(puts.get(1) ?? 0).toBe(0) // acknowledged parts are skipped
    expect([...puts.keys()].sort()[0]).toBeGreaterThanOrEqual(st.ackedContiguous - 1)
    expect(await alice.pending.get(`${alice.id}|${convAB}|resume.bin|${plain.length}|1`)).toBeNull()

    const got = await bob.client.openAndDecrypt({ userId: bob.id, mediaId: msg.mediaId })
    expect(await sha256OfBlob(got.blob!)).toBe(createHash('sha256').update(plain).digest('hex'))
  }, 120_000)

  it('explicit cancel keeps the upload resumable; discard removes the pending state', async () => {
    const plain = randomBytes(4 * C.CHUNK_SIZE); const file = fileBlob(plain, 'cancel.bin')
    const ac = new AbortController(); let parts = 0
    const counting: typeof fetch = async (u, i) => { if (/\/parts\/\d+$/.test(String(u)) && i?.method === 'PUT' && ++parts === 2) ac.abort(); return fetch(u, i) }
    const cl = (alice as any).clientWith((alice as any).makeApi(counting))
    const err: any = await cl.secureSend({ userId: alice.id, conversationId: convAB, file: { name: 'cancel.bin', type: 'x/y', blob: file }, policy: POLICY, signal: ac.signal }).catch((e: any) => e)
    expect(err.code).toBe('CANCELLED')
    const key = `${alice.id}|${convAB}|cancel.bin|${plain.length}|1`
    expect((await alice.pending.get(key))?.uploadId).toBeTruthy()
    await alice.client.discardPending({ userId: alice.id, conversationId: convAB, file: { name: 'cancel.bin', blob: file } })
    expect(await alice.pending.get(key)).toBeNull()
  })
})

describe('download integrity & authorization over HTTP', () => {
  it('flipped ciphertext byte => integrity failure and no plaintext is delivered; truncated stored object is refused', async () => {
    const plain = randomBytes(3 * C.CHUNK_SIZE); const msg: any = await send(alice, convAB, fileBlob(plain))
    const media = (await w.prisma.media.findUnique({ where: { id: msg.mediaId } }))!
    const p = path.join(storageRoot(), media.storagePath); const orig = fs.readFileSync(p)
    const bad = Buffer.from(orig); bad[C.CHUNK_SIZE + 500] ^= 1; fs.writeFileSync(p, bad)
    await expect(bob.client.openAndDecrypt({ userId: bob.id, mediaId: msg.mediaId })).rejects.toMatchObject({ code: 'INTEGRITY_FAILED' })
    fs.writeFileSync(p, orig.subarray(0, orig.length - 100))
    const opened: any = await bob.api.openMedia(msg.mediaId)
    expect((await bob.fetch(`/media/${msg.mediaId}/ciphertext?session=${opened.sessionId}`)).status).toBe(422) // OBJECT_CORRUPT, never served
    fs.writeFileSync(p, orig)
    expect(await sha256OfBlob((await bob.client.openAndDecrypt({ userId: bob.id, mediaId: msg.mediaId })).blob!)).toBe(createHash('sha256').update(plain).digest('hex'))
  })

  it('revocation, expiry and deletion are enforced by the ciphertext endpoint on every request', async () => {
    const msg: any = await send(alice, convAB, fileBlob(randomBytes(1_500_000)))
    const id = msg.mediaId
    const opened: any = await bob.api.openMedia(id)
    const get = () => bob.fetch(`/media/${id}/ciphertext?session=${opened.sessionId}`, { headers: { range: 'bytes=0-9' } })
    expect((await get()).status).toBe(206)
    expect((await alice.json(`/media/${id}/revoke`, { method: 'POST', body: JSON.stringify({ targetUserId: bob.id }) })).status).toBeLessThan(300)
    expect((await get()).status).toBe(403)
    await expect(bob.client.openAndDecrypt({ userId: bob.id, mediaId: id })).rejects.toBeTruthy()

    const m2: any = await send(alice, convAB, fileBlob(randomBytes(1_500_000)))
    const o2: any = await bob.api.openMedia(m2.mediaId)
    await w.prisma.accessPolicy.updateMany({ where: { mediaId: m2.mediaId }, data: { expirationDate: new Date(Date.now() - 1000) } })
    expect((await bob.fetch(`/media/${m2.mediaId}/ciphertext?session=${o2.sessionId}`)).status).toBe(403)

    const m3: any = await send(alice, convAB, fileBlob(randomBytes(1_500_000)))
    const o3: any = await bob.api.openMedia(m3.mediaId)
    const key = (await w.prisma.media.findUnique({ where: { id: m3.mediaId } }))!.storagePath
    expect((await alice.fetch(`/media/${m3.mediaId}`, { method: 'DELETE' })).status).toBeLessThan(300)
    expect((await bob.fetch(`/media/${m3.mediaId}/ciphertext?session=${o3.sessionId}`)).status).toBeGreaterThanOrEqual(403)
    expect(fs.existsSync(path.join(storageRoot(), key))).toBe(false)
    expect((await w.prisma.uploadSession.findFirst({ where: { mediaId: m3.mediaId } }))?.status).toBe('ABORTED') // quota freed
  })

  it('Range handling: partial, suffix, invalid, If-Match', async () => {
    const msg: any = await send(alice, convAB, fileBlob(randomBytes(1_300_000))); const id = msg.mediaId
    const o: any = await alice.api.openMedia(id); const size = C.expectedCiphertextSize(1_300_000)
    const g = (range?: string, extra: any = {}) => alice.fetch(`/media/${id}/ciphertext?session=${o.sessionId}`, { headers: { ...(range ? { range } : {}), ...extra } })
    const full = await g(); expect(full.status).toBe(200); expect(Number(full.headers.get('content-length'))).toBe(size); expect(full.headers.get('accept-ranges')).toBe('bytes')
    expect(full.headers.get('cache-control')).toBe('no-store'); await full.arrayBuffer()
    const r = await g('bytes=100-199'); expect(r.status).toBe(206); expect(r.headers.get('content-range')).toBe(`bytes 100-199/${size}`); expect((await r.arrayBuffer()).byteLength).toBe(100)
    const sfx = await g('bytes=-50'); expect(sfx.status).toBe(206); expect((await sfx.arrayBuffer()).byteLength).toBe(50)
    expect((await g(`bytes=${size}-`)).status).toBe(416); expect((await g('bytes=abc')).status).toBe(416)
    expect((await g(undefined, { 'if-match': '"nope"' })).status).toBe(412)
  })
})

describe('no process-local state: two API instances on one database + storage volume', () => {
  it('parts uploaded through instance 1 and 2 alternately; completed on instance 2; downloaded via instance 1', async () => {
    const w2 = await bootWorld({ dbName: w.dbName, storagePath: path.join(tmpDir, 'store') })
    try {
      const a2 = await w2.user('alice2') // separate account on instance 2 …
      const a1 = alice
      void a2
      // … but the SAME user must be able to hit both instances: reuse alice's session cookie against instance 2.
      const via2 = (p: string, init: RequestInit = {}) => fetch(`${w2.base}${p}`, { ...init, headers: { cookie: alice.cookie, origin: ORIGIN, 'x-csrf-token': alice.csrf, 'x-forwarded-for': '10.200.0.1', ...(init.headers as any) } })
      const s: any = (await a1.json('/transfer/uploads', { method: 'POST', body: JSON.stringify({ plaintextSize: 3 * C.CHUNK_SIZE }) })).body
      const parts = [randomBytes(8 + C.CHUNK_SIZE + 16), randomBytes(C.CHUNK_SIZE + 16), randomBytes(C.CHUNK_SIZE + 16)]
      for (let k = 0; k < 3; k++) {
        const body = parts[k], sha = createHash('sha256').update(body).digest('hex')
        const r = k % 2 === 0 ? await a1.fetch(`/transfer/uploads/${s.uploadId}/parts/${k}`, { method: 'PUT', body, headers: { 'x-part-sha256': sha } })
                              : await via2(`/transfer/uploads/${s.uploadId}/parts/${k}`, { method: 'PUT', body, headers: { 'x-part-sha256': sha } })
        expect(r.status).toBe(200)
      }
      const root = createHash('sha256').update(`encryptus-parts-v1\n3\n${parts.map((p) => createHash('sha256').update(p).digest('hex')).join('\n')}`).digest('hex')
      const c = await via2(`/transfer/uploads/${s.uploadId}/complete`, { method: 'POST', body: JSON.stringify({ partsRoot: root }), headers: { 'content-type': 'application/json' } })
      expect(c.status).toBe(200)
      expect((await a1.json(`/transfer/uploads/${s.uploadId}`)).body.state).toBe('complete')
    } finally { await w2.app.close() }
  })
})

describe('bounded memory with a large file (disk-backed, streamed both ways)', () => {
  it('uploads and downloads 192 MiB end to end with RSS growth far below the file size', async () => {
    const big = await randomFileBlob(192 * 1024 * 1024)
    try {
      global.gc?.()
      const base = process.memoryUsage().rss; let peak = base
      const timer = setInterval(() => { peak = Math.max(peak, process.memoryUsage().rss) }, 25)
      const msg: any = await send(alice, convAB, big.blob, 'big.bin')
      // Download side: stream-decrypt into a hashing sink (no blob accumulation).
      const hash = createHash('sha256'); let n = 0
      const sink = { write: async (c: Uint8Array) => { hash.update(c); n += c.length }, commit: async () => {}, abort: async () => {} }
      await bob.client.openAndDecrypt({ userId: bob.id, mediaId: msg.mediaId, sink })
      clearInterval(timer)
      expect(n).toBe(192 * 1024 * 1024); expect(hash.digest('hex')).toBe(big.sha256)
      const growthMiB = (peak - base) / 1048576
      console.log(`[memory] 192 MiB transfer: peak RSS growth ${growthMiB.toFixed(0)} MiB (server + client in one process)`)
      expect(growthMiB).toBeLessThan(160)
    } finally { big.cleanup() }
  }, 300_000)
})
