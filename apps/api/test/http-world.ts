/**
 * Real-stack test world: the actual NestJS app (AppModule + configureApp) listening on a real TCP port, real PostgreSQL,
 * real cookie + CSRF authentication, and the REAL browser client code (E2eeClient + @encryptus/transfer) talking to it over fetch.
 * Nothing here is stubbed except the browser's IndexedDB (replaced by in-memory stores).
 */
import { Test } from '@nestjs/testing'
import type { INestApplication } from '@nestjs/common'
import * as C from '@encryptus/crypto'
import { uploadBlob, downloadAndDecrypt } from '@encryptus/transfer'
import { E2eeClient, memoryPendingStore, type E2eeApi, type PendingStore } from '../../web/src/e2ee/client'
import { memoryKeyStore } from '../../web/src/e2ee/keystore'
import { memoryTrustStore } from '../../web/src/e2ee/trust'
import { newDb } from './pg-harness'
import { dbUrl } from './prisma-harness'

export const ORIGIN = 'http://localhost:3001'
export const PASSWORD = 'correct-horse-battery'
export const RP = 'correct horse battery staple' // recovery passphrase

export interface World {
  app: INestApplication; base: string; pool: any; prisma: any; dbName: string
  close(): Promise<void>
  user(name: string, opts?: { fetchImpl?: typeof fetch }): Promise<TestUser>
}
export interface TestUser {
  id: string; name: string; fetch: (path: string, init?: RequestInit) => Promise<Response>
  json: (path: string, init?: RequestInit) => Promise<{ status: number; body: any }>
  api: E2eeApi; client: E2eeClient; pending: PendingStore; ledgers: Map<string, C.MemoryLedgerStore>
  cookie: string; csrf: string
  /** a client sharing this user's identity/keys/pending state but with a different transport (e.g. a flaky network) */
  clientWith(api: E2eeApi): E2eeClient
}

let ipn = 0
export async function bootWorld(opts: { dbName?: string; storagePath?: string } = {}): Promise<World> {
  let name = opts.dbName, pool: any
  if (!name) { const d = await newDb(); name = d.name; pool = d.pool }
  process.env.DATABASE_URL = dbUrl(name)
  process.env.CORS_ORIGINS = ORIGIN; process.env.TRUST_PROXY_HOPS = '1'; delete process.env.COOKIE_SECURE
  process.env.NODE_ENV = 'test'
  if (opts.storagePath) process.env.TRANSFER_STORAGE_PATH = opts.storagePath
  const { AppModule } = await import('../src/app.module.js'); const { configureApp } = await import('../src/app.setup.js')
  const mod = await Test.createTestingModule({ imports: [AppModule] }).compile()
  const app = mod.createNestApplication(); configureApp(app); await app.init(); await app.listen(0, '127.0.0.1')
  const addr: any = app.getHttpServer().address()
  const base = `http://127.0.0.1:${addr.port}/api`
  const { PrismaService } = await import('../src/prisma.service.js')

  const world: World = {
    app, base, pool, prisma: app.get(PrismaService) as any, dbName: name,
    close: async () => { await app.close(); await pool?.end?.() },
    user: async (uname, o = {}) => {
      const f = o.fetchImpl ?? fetch
      const xff = `10.9.${(ipn >> 8) & 255}.${ipn++ & 255}` // one stable client IP per test user (own throttle bucket)
      const reg = await f(`${base}/auth/register`, {
        method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN, 'x-forwarded-for': xff },
        body: JSON.stringify({ email: `${uname}@example.test`, username: uname, password: PASSWORD, name: uname }),
      })
      if (reg.status !== 201) throw new Error(`register failed ${reg.status}: ${await reg.text()}`)
      const body: any = await reg.json()
      const cookie = (reg.headers.getSetCookie()[0] || '').split(';')[0]
      const csrf: string = body.csrfToken
      const hdr = (extra: Record<string, string> = {}): Record<string, string> => ({ cookie, origin: ORIGIN, 'x-csrf-token': csrf, 'x-forwarded-for': xff, ...extra })
      const ufetch = (path: string, init: RequestInit = {}) => f(`${base}${path}`, { ...init, headers: { ...hdr(), ...(init.headers as any) } })
      const json = async (path: string, init: RequestInit = {}) => {
        const hasBody = init.body !== undefined
        const r = await ufetch(path, { ...init, headers: { ...(hasBody ? { 'content-type': 'application/json' } : {}), ...(init.headers as any) } })
        const t = await r.text(); let b: any = t; try { b = JSON.parse(t) } catch { /* not json */ }
        return { status: r.status, body: b }
      }
      const ok = async (path: string, init?: RequestInit) => { const r = await json(path, init); if (r.status >= 400) throw Object.assign(new Error(`HTTP ${r.status} ${path}`), { response: { status: r.status, data: r.body } }); return r.body }
      const jbody = (v: unknown): RequestInit => ({ method: 'POST', body: JSON.stringify(v) })
      const common = (fetchImpl: typeof fetch) => ({ baseUrl: base, fetch: fetchImpl, requestInit: (): RequestInit => ({ headers: hdr() }), retry: { attempts: 3, baseDelayMs: 5 } })

      const makeApi = (fetchImpl: typeof fetch = f): E2eeApi => ({
        getMyKeys: () => ok('/keys/me'),
        registerKey: (b) => ok('/keys', jbody({ publicKey: b.publicKey, signingPublicKey: b.signingPublicKey, algorithm: 'ECDH-P256' })),
        rotateKey: (b, currentPassword) => ok('/keys/rotate', jbody({ ...b, currentPassword })),
        getActiveKey: (id) => ok(`/keys/users/${id}/active`),
        getBackup: async () => { const r = await json('/keys/backup'); if (r.status === 404) return null; if (r.status >= 400) throw new Error('backup'); return r.body },
        putBackup: async (keyId, blob) => { await ok('/keys/backup', jbody({ keyId, blob })) },
        getConversationKeys: (id) => ok(`/keys/conversations/${id}`),
        uploadObject: (blob, o) => uploadBlob(blob, { ...o, ...common(fetchImpl), uploadsPath: '/transfer/uploads' }),
        finalizeE2ee: (m) => ok('/media/e2ee/finalize', jbody(m)),
        sendSecureMessage: (id, m) => ok(`/conversations/${id}/messages`, jbody({ type: 'SECURE_TEXT', message: m })),
        getMessages: (id, o = {}) => ok(`/conversations/${id}/messages?${new URLSearchParams(Object.entries(o).filter(([, v]) => v !== undefined).map(([k, v]) => [k, String(v)]))}`),
        sendMessage: (id, d) => ok(`/conversations/${id}/messages`, jbody(d)),
        getMyEnvelopes: async (id) => (await ok(`/media/${id}/envelope`)).envelopes,
        openMedia: (id) => ok(`/media/${id}/open`, { method: 'POST' }),
        downloadObject: async (mediaId, sessionId, o) => { await downloadAndDecrypt({ ...o, ...common(fetchImpl), objectId: mediaId, objectPath: `/media/${mediaId}/ciphertext?session=${sessionId}` }) },
        downloadLinkObject: async (token, dl, o) => { await downloadAndDecrypt({ ...o, baseUrl: base, fetch: fetchImpl, retry: { attempts: 3, baseDelayMs: 5 }, objectId: token, objectPath: `/media/link/${token}/ciphertext?dl=${dl}` }) },
      })
      const keys = memoryKeyStore(), trust = memoryTrustStore(), pending = memoryPendingStore(), ledgers = new Map<string, C.MemoryLedgerStore>()
      const ledgerFor = (id: string) => { if (!ledgers.has(id)) ledgers.set(id, new C.MemoryLedgerStore()); return ledgers.get(id)! }
      const mk = (api: E2eeApi) => new E2eeClient(api, keys, trust, { pending, ledgers: ledgerFor })
      const api = makeApi()
      return { id: body.user.id, name: uname, fetch: ufetch, json, api, client: mk(api), pending, ledgers, cookie, csrf, clientWith: mk, ...{ makeApi } } as any
    },
  }
  return world
}

export async function directConversation(a: TestUser, b: TestUser) {
  const r = await a.json('/conversations', { method: 'POST', body: JSON.stringify({ type: 'DIRECT', memberIds: [b.id] }) })
  if (r.status >= 300) throw new Error(`create conversation ${r.status} ${JSON.stringify(r.body)}`)
  return r.body.id as string
}

/** A file-backed Blob (read from disk by streaming, like a browser File): content generated chunk by chunk, never held whole. */
export async function randomFileBlob(bytes: number) {
  const fs = await import('node:fs'), os = await import('node:os'), path = await import('node:path'), { createHash, randomBytes } = await import('node:crypto')
  const p = path.join(os.tmpdir(), `eu-test-${randomBytes(6).toString('hex')}.bin`)
  const h = createHash('sha256'); const ws = fs.createWriteStream(p)
  for (let left = bytes; left > 0;) { const n = Math.min(left, 1 << 20); const b = randomBytes(n); h.update(b); if (!ws.write(b)) await new Promise((r) => ws.once('drain', r)); left -= n }
  await new Promise<void>((r) => ws.end(r))
  return { blob: await fs.openAsBlob(p), sha256: h.digest('hex'), path: p, cleanup: () => fs.rmSync(p, { force: true }) }
}
export async function sha256OfBlob(blob: Blob) {
  const { createHash } = await import('node:crypto'); const h = createHash('sha256')
  const reader = blob.stream().getReader()
  for (;;) { const { done, value } = await reader.read(); if (done) break; h.update(value) }
  return h.digest('hex')
}
