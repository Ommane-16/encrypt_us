import { describe, it, expect } from 'vitest'
import http from 'node:http'
import fs from 'node:fs/promises'
import { openAsBlob } from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { createHash, randomBytes } from 'node:crypto'
import * as c from '@encryptus/crypto'
import { UploadService } from '../src/server'
import { createTransferHandler } from '../src/http'
import { uploadBlob, downloadAndDecrypt, discardUpload, BlobSink, partsDigestRoot, partLength, partCount } from '../src/index'

const CS = c.CHUNK_SIZE
const rnd = (n: number) => { const u = new Uint8Array(n); for (let i = 0; i < n; i += 65536) crypto.getRandomValues(u.subarray(i, Math.min(n, i + 65536))); return u }
const sha = (u: Uint8Array) => createHash('sha256').update(u).digest('hex')

const shared = new Map<string, Set<string>>()
async function boot(limits: any = {}, now?: () => number) {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'xfer-'))
  const svc = new UploadService({ root, limits, now }); await svc.init()
  const handler = createTransferHandler({
    service: svc,
    authenticate: async (req) => (req.headers['x-user'] as string) ?? null,
    authorizeDownload: async (u, id, meta) => meta.userId === u || !!shared.get(id)?.has(u),
  })
  const server = http.createServer((q, r) => { handler(q, r) }); await new Promise<void>((r) => server.listen(0, '127.0.0.1', r))
  const base = `http://127.0.0.1:${(server.address() as any).port}`
  return { svc, root, base, close: async () => { server.closeAllConnections(); await new Promise((r) => server.close(r)); await fs.rm(root, { recursive: true, force: true }) } }
}
const api = (base: string, user: string | null, extra: any = {}) => ({ baseUrl: base, requestInit: () => ({ headers: user ? { 'x-user': user } : {} }), retry: { attempts: 3, baseDelayMs: 5 }, ...extra })
const raw = (base: string, user: string | null, p: string, init: RequestInit = {}) => fetch(base + p, { ...init, headers: { ...(user ? { 'x-user': user } : {}), ...(init.headers as any) } })
async function upload(base: string, user: string, data: Uint8Array, fek: Uint8Array, mediaId: string, ledger = new c.MemoryLedgerStore(), extra: any = {}) {
  return { ledger, res: await uploadBlob(new Blob([data as BlobPart]), { ...api(base, user), fek, mediaId, ledger, ...extra }) }
}
async function download(base: string, user: string, objectId: string, fek: Uint8Array, mediaId: string, extra: any = {}) {
  const sink = new BlobSink(); const r = await downloadAndDecrypt({ ...api(base, user), objectId, fek, mediaId, sink, ...extra })
  return { sink, r, bytes: new Uint8Array(await sink.blob!.arrayBuffer()) }
}

describe('end to end: browser client -> HTTP API -> disk -> recipient', () => {
  it('uploads ciphertext only, downloads, decrypts and the hashes match (sizes around chunk boundaries)', async () => {
    const s = await boot()
    try {
      for (const n of [0, 1, CS - 1, CS, CS + 1, 3 * CS + 17]) {
        const data = rnd(n), fek = c.generateFek(), mediaId = `m${n}`
        const { res } = await upload(s.base, 'alice', data, fek, mediaId)
        shared.set(res.objectId, new Set(['bob']))
        const stored = new Uint8Array(await fs.readFile(path.join(s.root, 'objects', `${res.objectId}.bin`)))
        expect(stored.length).toBe(c.expectedCiphertextSize(n)); expect(res.ciphertextSize).toBe(stored.length)
        if (n >= 64) expect(Buffer.from(stored).includes(Buffer.from(data.subarray(0, 64)))).toBe(false) // plaintext never reaches disk
        expect(await c.decryptFile(stored, fek, mediaId)).toEqual(data) // stored bytes are the standard V1 ciphertext
        const d = await download(s.base, 'bob', res.objectId, fek, mediaId)
        expect(d.r.verified).toBe(true); expect(sha(d.bytes)).toBe(sha(data))
      }
    } finally { await s.close() }
  }, 120000)

  it('unauthorised third party and unauthenticated callers are denied (same answer as "not found")', async () => {
    const s = await boot()
    try {
      const data = rnd(CS + 5), fek = c.generateFek()
      const { res } = await upload(s.base, 'alice', data, fek, 'm'); shared.set(res.objectId, new Set(['bob']))
      expect((await raw(s.base, 'mallory', `/objects/${res.objectId}`)).status).toBe(404)
      expect((await raw(s.base, null, `/objects/${res.objectId}`)).status).toBe(401)
      expect((await raw(s.base, 'bob', `/objects/${res.objectId}`, { method: 'DELETE' })).status).toBe(404) // recipients cannot delete
      await expect(download(s.base, 'mallory', res.objectId, fek, 'm')).rejects.toThrow()
      // a recipient without the right FEK/media id cannot decrypt even with access
      await expect(download(s.base, 'bob', res.objectId, c.generateFek(), 'm')).rejects.toThrow()
      await expect(download(s.base, 'bob', res.objectId, fek, 'other')).rejects.toThrow()
    } finally { await s.close() }
  })

  it('sessions are owner-scoped: another user cannot read, write, complete or abort someone else\'s upload; bad ids are rejected', async () => {
    const s = await boot()
    try {
      const st = await (await raw(s.base, 'alice', '/uploads', { method: 'POST', body: JSON.stringify({ plaintextSize: 10 }) })).json()
      for (const [m, p, b] of [['GET', ''], ['DELETE', ''], ['PUT', '/parts/0'], ['POST', '/complete']] as const) {
        const r = await raw(s.base, 'mallory', `/uploads/${st.uploadId}${p}`, { method: m, body: m === 'GET' || m === 'DELETE' ? undefined : (p === '/complete' ? JSON.stringify({ partsRoot: 'a'.repeat(64) }) : new Uint8Array(1)), headers: { 'x-part-sha256': 'a'.repeat(64) } })
        expect(r.status).toBe(404)
      }
      for (const bad of ['..', '../x', '%2e%2e', 'g'.repeat(32), '0'.repeat(31)]) expect((await raw(s.base, 'alice', `/uploads/${bad}`)).status).toBe(404)
      expect((await raw(s.base, 'alice', '/objects/..%2f..%2fetc%2fpasswd')).status).toBe(404)
    } finally { await s.close() }
  })
})

describe('resumable upload', () => {
  it('interrupt after N parts, resume with the same session + ledger: completes, plaintext matches, no part re-uploaded', async () => {
    const s = await boot()
    try {
      const data = rnd(5 * CS + 99), fek = c.generateFek(), ledger = new c.MemoryLedgerStore(); let sessionId = ''
      const ac = new AbortController()
      await expect(uploadBlob(new Blob([data as BlobPart]), { ...api(s.base, 'alice'), fek, mediaId: 'r', ledger, signal: ac.signal, onSession: (id) => { sessionId = id }, onProgress: (p) => { if (p.partsDone === 3) ac.abort() } })).rejects.toThrow()
      const st = await (await raw(s.base, 'alice', `/uploads/${sessionId}`)).json()
      expect(st.ackedContiguous).toBeGreaterThanOrEqual(3); expect(st.state).toBe('open')
      const res = await uploadBlob(new Blob([data as BlobPart]), { ...api(s.base, 'alice'), fek, mediaId: 'r', ledger, sessionId })
      expect(res.resumedFromPart).toBeGreaterThanOrEqual(3)
      shared.set(res.objectId, new Set(['bob']))
      expect(sha((await download(s.base, 'bob', res.objectId, fek, 'r')).bytes)).toBe(sha(data))
      expect((await ledger.readAll()).length).toBe(1 + 6) // ledger intact (kept in memory store; IndexedDB store would be cleared)
    } finally { await s.close() }
  }, 60000)

  it('lost acknowledgement: server stored the part but the client saw a network error -> retry is a safe duplicate', async () => {
    const s = await boot()
    try {
      const data = rnd(3 * CS + 1), fek = c.generateFek(); let dropped = 0
      const flaky: typeof fetch = async (u, init) => { const r = await fetch(u, init); if (String(u).includes('/parts/1') && dropped++ < 2) throw new TypeError('connection reset'); return r }
      const { res } = await upload(s.base, 'alice', data, fek, 'lost', undefined, { fetch: flaky })
      expect(dropped).toBeGreaterThanOrEqual(3)
      expect(sha((await (async () => { shared.set(res.objectId, new Set(['alice'])); return download(s.base, 'alice', res.objectId, fek, 'lost') })()).bytes)).toBe(sha(data))
    } finally { await s.close() }
  })

  it('browser-reload equivalent: a NEW call with only (sessionId, ledger store) resumes; missing ledger with acked parts is refused', async () => {
    const s = await boot()
    try {
      const data = rnd(4 * CS), fek = c.generateFek(), ledger = new c.MemoryLedgerStore(); let sessionId = ''; const ac = new AbortController()
      await uploadBlob(new Blob([data as BlobPart]), { ...api(s.base, 'alice'), fek, mediaId: 'rl', ledger, signal: ac.signal, onSession: (i) => { sessionId = i }, onProgress: (p) => { if (p.partsDone === 2) ac.abort() } }).catch(() => {})
      // ledger lost (e.g. site data cleared) but the server holds acknowledged parts: MUST refuse
      await expect(uploadBlob(new Blob([data as BlobPart]), { ...api(s.base, 'alice'), fek, mediaId: 'rl', ledger: new c.MemoryLedgerStore(), sessionId })).rejects.toThrow(/ledger|resum/i)
      const ok = await uploadBlob(new Blob([data as BlobPart]), { ...api(s.base, 'alice'), fek, mediaId: 'rl', ledger, sessionId })
      expect(ok.objectId).toBe(sessionId)
    } finally { await s.close() }
  })

  it('all parts already uploaded but the complete response was lost: resume just completes', async () => {
    const s = await boot()
    try {
      const data = rnd(3 * CS + 1), fek = c.generateFek(), ledger = new c.MemoryLedgerStore(); let sid = ''
      let failComplete = 3; const f: typeof fetch = async (u, i) => { const r = await fetch(u, i); if (String(u).endsWith('/complete') && failComplete-- > 0) throw new TypeError('reset'); return r }
      await expect(uploadBlob(new Blob([data as BlobPart]), { ...api(s.base, 'alice', { retry: { attempts: 2, baseDelayMs: 1 } }), fek, mediaId: 'lc', ledger, fetch: f, onSession: (i) => { sid = i } })).rejects.toThrow()
      const res = await uploadBlob(new Blob([data as BlobPart]), { ...api(s.base, 'alice'), fek, mediaId: 'lc', ledger, sessionId: sid })
      expect(res.resumedFromPart).toBe(4); shared.set(res.objectId, new Set(['alice']))
      expect(sha((await download(s.base, 'alice', res.objectId, fek, 'lc')).bytes)).toBe(sha(data))
    } finally { await s.close() }
  })

  it('EDITING the already-uploaded region before resuming is detected (no hybrid file), and nothing new is sent', async () => {
    const s = await boot()
    try {
      const data = rnd(5 * CS), fek = c.generateFek(), ledger = new c.MemoryLedgerStore(); let sid = ''; const ac = new AbortController()
      await uploadBlob(new Blob([data as BlobPart]), { ...api(s.base, 'alice'), fek, mediaId: 'ed', ledger, signal: ac.signal, onSession: (i) => { sid = i }, onProgress: (p) => { if (p.partsDone === 3) ac.abort() } }).catch(() => {})
      const edited = data.slice(); edited[CS + 9] ^= 1 // inside chunk 1, which the server already holds
      const before = (await (await raw(s.base, 'alice', `/uploads/${sid}`)).json()).ackedContiguous
      await expect(uploadBlob(new Blob([edited as BlobPart]), { ...api(s.base, 'alice'), fek, mediaId: 'ed', ledger, sessionId: sid })).rejects.toThrow(/changed/i)
      expect((await (await raw(s.base, 'alice', `/uploads/${sid}`)).json()).ackedContiguous).toBe(before)
      // the unedited file still resumes fine
      expect((await uploadBlob(new Blob([data as BlobPart]), { ...api(s.base, 'alice'), fek, mediaId: 'ed', ledger, sessionId: sid })).objectId).toBe(sid)
    } finally { await s.close() }
  }, 60000)

  it('changed source file between attempts is refused before any conflicting bytes are sent (nonce safety)', async () => {
    const s = await boot()
    try {
      const data = rnd(4 * CS + 5), fek = c.generateFek(), ledger = new c.MemoryLedgerStore(); let sessionId = ''; const ac = new AbortController()
      await uploadBlob(new Blob([data as BlobPart]), { ...api(s.base, 'alice'), fek, mediaId: 'ch', ledger, signal: ac.signal, onSession: (i) => { sessionId = i }, onProgress: (p) => { if (p.partsDone === 2) ac.abort() } }).catch(() => {})
      const before = (await (await raw(s.base, 'alice', `/uploads/${sessionId}`)).json()).partHashes
      const edited = data.slice(); edited[2 * CS + 3] ^= 1 // inside a chunk the server does NOT yet have but the ledger may
      await expect(uploadBlob(new Blob([edited as BlobPart]), { ...api(s.base, 'alice'), fek, mediaId: 'ch', ledger, sessionId })).rejects.toThrow()
      const after = (await (await raw(s.base, 'alice', `/uploads/${sessionId}`)).json()).partHashes
      for (const k of Object.keys(before)) expect(after[k]).toBe(before[k]) // acknowledged parts untouched
    } finally { await s.close() }
  }, 60000)

  it('server-side rules: duplicate ok, conflicting replacement 409, out-of-order accepted, size/digest checked, incomplete completion refused, wrong root refused', async () => {
    const s = await boot()
    try {
      const size = 3 * CS, st = await (await raw(s.base, 'alice', '/uploads', { method: 'POST', body: JSON.stringify({ plaintextSize: size }) })).json()
      const L = (k: number) => partLength(k, size), body = (k: number) => rnd(L(k))
      const put = (k: number, b: Uint8Array, digest = sha(b)) => raw(s.base, 'alice', `/uploads/${st.uploadId}/parts/${k}`, { method: 'PUT', body: b, headers: { 'x-part-sha256': digest } })
      const p2 = body(2); expect((await put(2, p2)).status).toBe(200) // out of order
      expect((await (await raw(s.base, 'alice', `/uploads/${st.uploadId}`)).json()).ackedContiguous).toBe(0) // contiguous count unaffected
      expect(await (await put(2, p2)).json()).toEqual({ duplicate: true })
      expect((await put(2, body(2))).status).toBe(409) // different bytes for a stored part
      expect((await put(0, body(0).subarray(1))).status).toBe(422) // short
      expect((await put(0, rnd(L(0) + 1))).status).toBe(413) // long
      expect((await put(0, body(0), 'f'.repeat(64))).status).toBe(422) // wrong digest
      expect((await put(7, body(0))).status).toBe(400) // index out of range
      const p0 = body(0), p1 = body(1)
      const rootOf = (h: string[]) => partsDigestRoot(h)
      const complete = async (root: string) => raw(s.base, 'alice', `/uploads/${st.uploadId}/complete`, { method: 'POST', body: JSON.stringify({ partsRoot: root }) })
      expect((await complete(await rootOf([sha(p0), sha(p1), sha(p2)]))).status).toBe(409) // INCOMPLETE
      await put(0, p0); await put(1, p1)
      expect((await complete(await rootOf([sha(p0), sha(p1), sha(rnd(5))]))).status).toBe(422) // wrong root
      expect((await complete('zz')).status).toBe(400)
      const ok = await complete(await rootOf([sha(p0), sha(p1), sha(p2)])); expect(ok.status).toBe(200)
      expect((await complete(await rootOf([sha(p0), sha(p1), sha(p2)]))).status).toBe(200) // idempotent retry
      expect((await complete(await rootOf([sha(p2), sha(p1), sha(p0)]))).status).toBe(409) // different root for completed object
      expect((await raw(s.base, 'alice', `/uploads/${st.uploadId}`)).status).toBe(200)
      expect((await (await raw(s.base, 'alice', `/uploads/${st.uploadId}`)).json()).state).toBe('complete')
    } finally { await s.close() }
  })

  it('concurrency: parallel part uploads, parallel duplicates of one part, parallel completes -> one consistent object', async () => {
    const s = await boot()
    try {
      const size = 6 * CS, st = await (await raw(s.base, 'alice', '/uploads', { method: 'POST', body: JSON.stringify({ plaintextSize: size }) })).json()
      const parts = Array.from({ length: 6 }, (_, k) => rnd(partLength(k, size)))
      const put = (k: number, b = parts[k]) => raw(s.base, 'alice', `/uploads/${st.uploadId}/parts/${k}`, { method: 'PUT', body: b, headers: { 'x-part-sha256': sha(b) } })
      const rs = await Promise.all([...parts.map((_, k) => put(k)), put(3), put(3), put(3)])
      expect(rs.every((r) => r.status === 200)).toBe(true)
      const dupes = (await Promise.all(rs.slice(6).map((r) => r.json()))).filter((j: any) => j.duplicate).length; expect(dupes).toBeGreaterThanOrEqual(2)
      expect(await fs.readdir(path.join(s.root, 'sessions', st.uploadId, 'parts')).then((l) => l.length)).toBe(6)
      const root = await partsDigestRoot(parts.map(sha))
      const cs = await Promise.all(Array.from({ length: 4 }, () => raw(s.base, 'alice', `/uploads/${st.uploadId}/complete`, { method: 'POST', body: JSON.stringify({ partsRoot: root }) })))
      expect(cs.map((r) => r.status)).toEqual([200, 200, 200, 200])
      const obj = await fs.readFile(path.join(s.root, 'objects', `${st.uploadId}.bin`))
      expect(sha(obj)).toBe(sha(Buffer.concat(parts)))
    } finally { await s.close() }
  })
})

describe('integrity on download', () => {
  async function stored(s: any, n = 4 * CS + 10) {
    const data = rnd(n), fek = c.generateFek(); const { res } = await upload(s.base, 'alice', data, fek, 'dl')
    return { data, fek, id: res.objectId, file: path.join(s.root, 'objects', `${res.objectId}.bin`) }
  }
  it('bit-flip anywhere in stored ciphertext -> rejected, sink aborted, never committed', async () => {
    const s = await boot()
    try {
      const o = await stored(s); const buf = await fs.readFile(o.file)
      for (const pos of [2, 8 + 5, 8 + CS + 16 + 100, buf.length - 3]) {
        const bad = Buffer.from(buf); bad[pos] ^= 1; await fs.writeFile(o.file, bad)
        const sink = new BlobSink(); let aborted = false; const a = sink.abort.bind(sink); sink.abort = async (r) => { aborted = true; return a() }
        const err = await downloadAndDecrypt({ ...api(s.base, 'alice'), objectId: o.id, fek: o.fek, mediaId: 'dl', sink }).catch((e) => e)
        expect(err.code).toBe('AUTH_FAILED') // classified as tampering, not as a network problem to retry
        expect(aborted).toBe(true); expect(sink.blob).toBe(undefined)
      }
    } finally { await s.close() }
  }, 60000)
  it('truncation (boundary and mid-chunk), extra bytes, and chunk swaps are rejected', async () => {
    const s = await boot()
    try {
      const o = await stored(s); const buf = await fs.readFile(o.file), STEP = CS + 16
      // any mismatch between stored bytes and recorded size is refused up front (OBJECT_CORRUPT), including appended bytes
      const variants: Buffer[] = [buf.subarray(0, 8 + 2 * STEP), buf.subarray(0, buf.length - 1), Buffer.concat([buf, Buffer.from([1, 2, 3])]),
        Buffer.concat([buf.subarray(0, 8), buf.subarray(8 + STEP, 8 + 2 * STEP), buf.subarray(8, 8 + STEP), buf.subarray(8 + 2 * STEP)])]
      const t0 = Date.now()
      for (const v of variants) {
        await fs.writeFile(o.file, v)
        const sink = new BlobSink()
        // object metadata still advertises the original size; a short/long file may fail at transport level or at authentication: both must reject
        await expect(downloadAndDecrypt({ ...api(s.base, 'alice', { retry: { attempts: 1, baseDelayMs: 1 } }), objectId: o.id, fek: o.fek, mediaId: 'dl', sink })).rejects.toThrow()
        expect(sink.blob).toBe(undefined)
      }
      expect(Date.now() - t0).toBeLessThan(5000) // fails fast, never hangs on a short body
    } finally { await s.close() }
  }, 60000)
  it('interrupted download resumes at the next verified chunk and yields the exact file', async () => {
    const s = await boot()
    try {
      const o = await stored(s, 6 * CS + 3); let cut = 0
      const flaky: typeof fetch = async (u, init) => {
        const r = await fetch(u, init)
        const range = (init?.headers as any)?.range as string
        if (range && !range.startsWith('bytes=0-7') && cut < 2 && r.body) { // kill the body after ~2.5 chunks, twice
          cut++; let n = 0; const rd = r.body.getReader()
          return new Response(new ReadableStream({ async pull(ctl) { const x = await rd.read(); if (x.done) return ctl.close(); n += x.value.length; ctl.enqueue(x.value); if (n > 2.5 * (CS + 16)) { await rd.cancel(); ctl.error(new TypeError('terminated')) } } }), { status: r.status, headers: r.headers })
        }
        return r
      }
      const d = await download(s.base, 'alice', o.id, o.fek, 'dl', { fetch: flaky })
      expect(cut).toBe(2); expect(sha(d.bytes)).toBe(sha(o.data)) // every byte exactly once, in order
    } finally { await s.close() }
  }, 60000)
  it('object replaced between resumes is detected (If-Match / ETag)', async () => {
    const s = await boot()
    try {
      const o = await stored(s, 3 * CS); const other = await stored(s, 3 * CS); let swapped = false
      const f: typeof fetch = async (u, init) => { const hdr = (init?.headers as any) ?? {}; if (hdr.range && !hdr.range.startsWith('bytes=0-7') && !swapped) { swapped = true; hdr['if-match'] = '"' + '0'.repeat(64) + '"' } return fetch(u, init) }
      await expect(download(s.base, 'alice', o.id, o.fek, 'dl', { fetch: f })).rejects.toThrow()
    } finally { await s.close() }
  })
  it('Range handling: valid, suffix, open-ended, and invalid ranges', async () => {
    const s = await boot()
    try {
      const o = await stored(s, CS); const size = c.expectedCiphertextSize(CS)
      const r = (h: string) => raw(s.base, 'alice', `/objects/${o.id}`, { headers: { range: h } })
      expect((await r('bytes=0-3')).status).toBe(206)
      const suf = await r('bytes=-16'); expect(suf.status).toBe(206); expect((await suf.arrayBuffer()).byteLength).toBe(16)
      expect((await r(`bytes=${size}-`)).status).toBe(416); expect((await r('bytes=5-2')).status).toBe(416); expect((await r('bytes=abc')).status).toBe(416); expect((await r('bytes=0-1,5-6')).status).toBe(416)
      expect((await raw(s.base, 'alice', `/objects/${o.id}`)).headers.get('content-length')).toBe(String(size))
    } finally { await s.close() }
  })
})

describe('limits, expiry, cleanup', () => {
  it('max file size, active-session cap and storage quota are enforced per user', async () => {
    const s = await boot({ maxFileBytes: 10 * CS, maxActiveSessionsPerUser: 2, maxStoredBytesPerUser: 12 * CS })
    try {
      const mk = (u: string, n: number) => raw(s.base, u, '/uploads', { method: 'POST', body: JSON.stringify({ plaintextSize: n }) })
      expect((await mk('a', 11 * CS)).status).toBe(413)
      expect((await mk('a', -1)).status).toBe(400); expect((await mk('a', 1.5)).status).toBe(400); expect((await mk('a', 'x' as any)).status).toBe(400)
      expect((await mk('a', 5 * CS)).status).toBe(201); expect((await mk('a', 5 * CS)).status).toBe(201)
      expect((await mk('a', 1)).status).toBe(429) // two active sessions already
      expect((await mk('b', 10 * CS)).status).toBe(201); expect((await mk('b', 3 * CS)).status).toBe(413) // quota 12 MiB
      expect((await mk('c', 5 * CS)).status).toBe(201) // other users unaffected
    } finally { await s.close() }
  })
  it('concurrent session creation cannot exceed the cap', async () => {
    const s = await boot({ maxActiveSessionsPerUser: 3 })
    try {
      const rs = await Promise.all(Array.from({ length: 10 }, () => raw(s.base, 'a', '/uploads', { method: 'POST', body: JSON.stringify({ plaintextSize: 10 }) })))
      expect(rs.filter((r) => r.status === 201).length).toBe(3)
    } finally { await s.close() }
  })
  it('expired sessions are refused (410) and cleaned up, including stored parts', async () => {
    let t = 1_000_000; const s = await boot({ sessionTtlMs: 1000 }, () => t)
    try {
      const st = await (await raw(s.base, 'a', '/uploads', { method: 'POST', body: JSON.stringify({ plaintextSize: 10 }) })).json()
      const b = rnd(partLength(0, 10)); expect((await raw(s.base, 'a', `/uploads/${st.uploadId}/parts/0`, { method: 'PUT', body: b, headers: { 'x-part-sha256': sha(b) } })).status).toBe(200)
      const st2 = await (await raw(s.base, 'b', '/uploads', { method: 'POST', body: JSON.stringify({ plaintextSize: 10 }) })).json()
      t += 5000
      expect((await raw(s.base, 'a', `/uploads/${st.uploadId}/parts/0`, { method: 'PUT', body: b, headers: { 'x-part-sha256': sha(b) } })).status).toBe(410)
      expect((await s.svc.cleanupExpired()).removedSessions).toBeGreaterThanOrEqual(1)
      expect(await fs.readdir(path.join(s.root, 'sessions'))).toEqual([]) // session 2 expired too
      expect((await raw(s.base, 'b', `/uploads/${st2.uploadId}`)).status).toBe(404)
    } finally { await s.close() }
  })
  it('abort deletes the session; deleting an object removes ciphertext and metadata; a leftover half-created session is cleaned', async () => {
    const s = await boot()
    try {
      const st = await (await raw(s.base, 'a', '/uploads', { method: 'POST', body: JSON.stringify({ plaintextSize: 10 }) })).json()
      expect((await raw(s.base, 'a', `/uploads/${st.uploadId}`, { method: 'DELETE' })).status).toBe(204)
      expect((await raw(s.base, 'a', `/uploads/${st.uploadId}`)).status).toBe(404)
      const { res } = await upload(s.base, 'a', rnd(1000), c.generateFek(), 'del')
      expect((await raw(s.base, 'a', `/objects/${res.objectId}`, { method: 'DELETE' })).status).toBe(204)
      expect(await fs.readdir(path.join(s.root, 'objects'))).toEqual([])
      await fs.mkdir(path.join(s.root, 'sessions', 'f'.repeat(32), 'parts'), { recursive: true }) // crash before meta.json was written
      expect((await s.svc.cleanupExpired()).removedSessions).toBe(1)
    } finally { await s.close() }
  })
  it('discardUpload removes both the server session and the local ledger', async () => {
    const s = await boot()
    try {
      let sid = ''; const ac = new AbortController(); const ledger = Object.assign(new c.MemoryLedgerStore(), { clear: async function (this: any) { this.records = [] } })
      await uploadBlob(new Blob([rnd(3 * CS) as BlobPart]), { ...api(s.base, 'a'), fek: c.generateFek(), mediaId: 'x', ledger, signal: ac.signal, onSession: (i) => { sid = i }, onProgress: (p) => { if (p.partsDone === 1) ac.abort() } }).catch(() => {})
      expect(ledger.records.length).toBeGreaterThan(0)
      await discardUpload({ ...api(s.base, 'a'), ledger, sessionId: sid })
      expect(ledger.records.length).toBe(0); expect((await raw(s.base, 'a', `/uploads/${sid}`)).status).toBe(404)
    } finally { await s.close() }
  })
})

describe('bounded memory (real files, real sockets; client+server share this process, so figures are conservative)', () => {
  async function measure(sizeMiB: number) {
    const s = await boot(); const src = path.join(s.root, 'src.bin'); const fh = await fs.open(src, 'w')
    const blk = rnd(1 << 20); for (let i = 0; i < sizeMiB; i++) await fh.write(blk, 0, blk.length); await fh.close()
    const fek = c.generateFek(); const blob = await openAsBlob(src)
    global.gc?.(); const base0 = process.memoryUsage().rss; let peak = base0
    const tmr = setInterval(() => { peak = Math.max(peak, process.memoryUsage().rss) }, 5)
    const t0 = Date.now()
    const res = await uploadBlob(blob, { ...api(s.base, 'a'), fek, mediaId: 'big', ledger: new c.MemoryLedgerStore() })
    const t1 = Date.now(); let lastSha = createHash('sha256'); let n = 0
    const sink = { write: async (u: Uint8Array) => { lastSha.update(u); n += u.length }, commit: async () => {}, abort: async () => {} }
    await downloadAndDecrypt({ ...api(s.base, 'a'), objectId: res.objectId, fek, mediaId: 'big', sink })
    const t2 = Date.now(); clearInterval(tmr); peak = Math.max(peak, process.memoryUsage().rss)
    const srcHash = createHash('sha256'); for await (const ch of (await fs.open(src)).createReadStream()) srcHash.update(ch)
    await s.close()
    return { grew: (peak - base0) / 1048576, upMs: t1 - t0, downMs: t2 - t1, same: lastSha.digest('hex') === srcHash.digest('hex'), n }
  }
  it('10 MiB and 100 MiB transfer round-trip with memory growth far below file size', async () => {
    for (const mib of [10, 100]) {
      const r = await measure(mib)
      console.log(`[memory] ${mib} MiB via HTTP: RSS growth=${r.grew.toFixed(1)} MiB, upload=${r.upMs} ms, download+decrypt=${r.downMs} ms`)
      expect(r.same).toBe(true); expect(r.n).toBe(mib * 1048576)
      if (mib >= 100) expect(r.grew).toBeLessThan(100)
    }
  }, 300000)
})

describe('signed digest-root verification and configurable endpoints (used by the integrated app)', () => {
  it('a download whose raw ciphertext does not match the signed root is rejected and the sink is aborted (nothing committed)', async () => {
    const s = await boot()
    try {
      const data = rnd(3 * CS + 5), fek = c.generateFek(), mediaId = 'root1'
      const { res } = await upload(s.base, 'alice', data, fek, mediaId)
      const ok = await download(s.base, 'alice', res.objectId, fek, mediaId, { plaintextSize: data.length, expectPartsRoot: res.partsRoot })
      expect(ok.r.verified).toBe(true); expect(sha(ok.bytes)).toBe(sha(data))

      let committed = false, aborted = false
      const sink = { write: async () => {}, commit: async () => { committed = true }, abort: async () => { aborted = true } }
      const err: any = await downloadAndDecrypt({ ...api(s.base, 'alice'), objectId: res.objectId, fek, mediaId, sink, plaintextSize: data.length, expectPartsRoot: 'f'.repeat(64) }).catch((e) => e)
      expect(err.code).toBe('INTEGRITY_FAILED'); expect(committed).toBe(false); expect(aborted).toBe(true)

      // wrong declared plaintext size is caught before any data is released
      const e2: any = await downloadAndDecrypt({ ...api(s.base, 'alice'), objectId: res.objectId, fek, mediaId, sink, plaintextSize: data.length + CS, expectPartsRoot: res.partsRoot }).catch((e) => e)
      expect(e2.code).toBe('INTEGRITY_FAILED')
    } finally { await s.close() }
  }, 60000)

  it('root verification survives a mid-download connection drop (restart on a part boundary)', async () => {
    const s = await boot()
    try {
      const data = rnd(4 * CS + 1), fek = c.generateFek(), mediaId = 'root2'
      const { res } = await upload(s.base, 'alice', data, fek, mediaId)
      let n = 0
      const flaky: typeof fetch = async (u, i) => {
        const r = await fetch(u, i)
        if (String(u).includes('/objects/') && r.status === 206 && ++n === 2 && r.body) { // cut the 2nd ranged response after ~1.5 chunks
          let sent = 0
          return new Response(r.body.pipeThrough(new TransformStream({ transform(ch, ctl) { if (sent > 1.5 * CS) { ctl.error(new TypeError('reset')); return } sent += ch.length; ctl.enqueue(ch) } })), { status: 206, headers: r.headers })
        }
        return r
      }
      const d = await download(s.base, 'alice', res.objectId, fek, mediaId, { plaintextSize: data.length, expectPartsRoot: res.partsRoot, fetch: flaky })
      expect(n).toBeGreaterThan(1); expect(sha(d.bytes)).toBe(sha(data))
    } finally { await s.close() }
  }, 60000)

  it('uploadsPath and objectPath relocate the endpoints (the NestJS API mounts them under /transfer/uploads and /media/:id/ciphertext)', async () => {
    const s = await boot()
    try {
      const prefix = http.createServer(async (q, r) => { // tiny proxy that mounts the protocol under a prefix
        const url = (q.url || '').replace(/^\/transfer\/uploads/, '/uploads').replace(/^\/media\/[^/]+\/ciphertext\?session=[^&]*/, (m) => `/objects/${m.split('/')[2]}`)
        const resp = await fetch(s.base + url, { method: q.method, headers: q.headers as any, body: ['GET', 'HEAD'].includes(q.method!) ? undefined : (q as any), duplex: 'half' } as any)
        r.writeHead(resp.status, Object.fromEntries(resp.headers)); r.end(Buffer.from(await resp.arrayBuffer()))
      })
      await new Promise<void>((r) => prefix.listen(0, '127.0.0.1', r))
      const base = `http://127.0.0.1:${(prefix.address() as any).port}`
      try {
        const data = rnd(CS + 10), fek = c.generateFek()
        const { res } = await upload(base, 'alice', data, fek, 'paths', new c.MemoryLedgerStore(), { uploadsPath: '/transfer/uploads' })
        const d = await download(base, 'alice', res.objectId, fek, 'paths', { objectPath: `/media/${res.objectId}/ciphertext?session=abc` })
        expect(sha(d.bytes)).toBe(sha(data))
      } finally { prefix.closeAllConnections(); prefix.close() }
    } finally { await s.close() }
  }, 60000)
})
