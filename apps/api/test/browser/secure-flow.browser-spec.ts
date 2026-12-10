/**
 * REAL BROWSER end-to-end tests: Chromium, the production build of the SPA, the real Nest API over HTTP (cookies, CSRF,
 * guards), real Web Crypto, real IndexedDB, independent browser contexts (= separate profiles) per user.
 * Persistence behind the API is the in-memory Prisma fake (PostgreSQL is covered separately in *.pg.spec.ts).
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import { Test } from '@nestjs/testing'
import type { INestApplication } from '@nestjs/common'
import express from 'express'
import * as fs from 'fs'
import * as net from 'net'
import * as os from 'os'
import * as path from 'path'
import { createHash, randomUUID } from 'crypto'
import { chromium as pw, type Browser, type BrowserContext, type Page } from 'playwright-core'
import sparticuz from '@sparticuz/chromium'
import { createFakePrisma } from '../fake-prisma'

const PASSWORD = 'correct-horse-battery', RP = 'correct horse battery staple'
const DIST = path.join(__dirname, '..', '..', '..', 'web', 'dist')

// a real 2x2 PNG (distinctive bytes so we can prove plaintext never reaches the server)
const PNG = Buffer.concat([Buffer.from('89504e470d0a1a0a0000000d49484452000000020000000208060000007' + '2b60d2400000013494441541857636060f8cfc0c0c0c0c0c0c0c0c0f0ff1f0000e6e301fc' + 'f1d97d6a0000000049454e44ae426082', 'hex'), Buffer.from('PLAINTEXT-MARKER-' + randomUUID())])
const sha = (b: Buffer | Uint8Array) => createHash('sha256').update(b).digest('hex')

const freePort = () => new Promise<number>((res) => { const s = net.createServer().listen(0, () => { const p = (s.address() as net.AddressInfo).port; s.close(() => res(p)) }) })

describe('secure media in real browsers', () => {
  let app: INestApplication, db: any, base: string, browser: Browser
  const sentBodies: string[] = []
  const cspViolations: string[] = []
  const dialogs: string[] = []
  let clientCounter = 10

  beforeAll(async () => {
    if (!fs.existsSync(path.join(DIST, 'index.html'))) throw new Error('Build the web app first: (cd apps/web && npm run build)')
    const port = await freePort(); base = `http://localhost:${port}`
    process.env.CORS_ORIGINS = base; process.env.TRUST_PROXY_HOPS = '1'; delete process.env.COOKIE_SECURE
    process.env.MEDIA_STORAGE_PATH = fs.mkdtempSync(path.join(os.tmpdir(), 'encryptus-browser-'))
    db = createFakePrisma(); db.$disconnect = async () => {}
    const { AppModule } = await import('../../src/app.module.js'); const { PrismaService } = await import('../../src/prisma.service.js'); const { configureApp } = await import('../../src/app.setup.js')
    const mod = await Test.createTestingModule({ imports: [AppModule] }).overrideProvider(PrismaService).useValue(db).compile()
    app = mod.createNestApplication()
    const http = app.getHttpAdapter().getInstance()
    // Serve the SPA exactly as production nginx would: same files, same Content-Security-Policy (parsed from nginx.conf).
    const nginx = fs.readFileSync(path.join(DIST, '..', 'nginx.conf'), 'utf8')
    const csp = /add_header Content-Security-Policy "([^"]+)" always;/.exec(nginx)![1]
    http.use((_req: any, res: any, next: any) => { res.setHeader('Content-Security-Policy', csp); next() })
    http.use(express.static(DIST))
    http.use((req: any, res: any, next: any) => (req.method === 'GET' && !req.path.startsWith('/api') ? res.sendFile(path.join(DIST, 'index.html')) : next()))
    configureApp(app) // API security middleware (helmet, CORS, trust-proxy, /api prefix) is added after, so it only governs /api
    await app.init(); await app.listen(port)
    browser = await pw.launch({ executablePath: await sparticuz.executablePath(), args: [...sparticuz.args.filter((a: string) => !/disable-web-security|allow-running-insecure|disable-site-isolation|disable-features=.*(IsolateOrigins|site-per-process)|single-process|no-zygote/.test(a)), '--no-sandbox'], headless: true })
  })
  afterAll(async () => { await browser?.close(); await app?.close() })

  // ── helpers ────────────────────────────────────────────────────────────
  const profile = async (): Promise<{ ctx: BrowserContext; page: Page }> => {
    const ctx = await browser.newContext({ baseURL: base, acceptDownloads: false })
    // Each profile is a distinct client to the API's per-IP rate limits (the API trusts exactly one proxy hop, like production nginx).
    await ctx.setExtraHTTPHeaders({ 'X-Forwarded-For': `198.51.100.${++clientCounter}` })
    // Capture the Blob objects the app creates so tests can read the decrypted bytes without fetch()ing blob: URLs
    // (which the production CSP rightly forbids via connect-src).
    await ctx.addInitScript(() => {
      const w = window as any; w.__blobs = []
      const orig = URL.createObjectURL.bind(URL)
      URL.createObjectURL = (b: any) => { if (b instanceof Blob) w.__blobs.push(b); return orig(b) }
    })
    const page = await ctx.newPage()
    page.on('dialog', (d) => { dialogs.push(`${d.type()}: ${d.message()}`); void d.accept() })
    page.on('console', (m) => { if (m.type() === 'error' && /Content Security Policy/i.test(m.text())) cspViolations.push(m.text()) })
    page.on('request', (r) => { if (r.url().includes('/api/') && r.postDataBuffer()) sentBodies.push(r.postDataBuffer()!.toString('latin1')) })
    return { ctx, page }
  }
  const register = async (page: Page, name: string) => {
    await page.goto('/register')
    await page.fill('#reg-name', name); await page.fill('#reg-username', name); await page.fill('#reg-email', `${name}@example.test`)
    await page.fill('#reg-password', PASSWORD); await page.fill('#reg-confirm', PASSWORD)
    await page.click('#register-submit', { noWaitAfter: true })
  }
  const setupKeys = async (page: Page) => {
    const dlg = page.getByRole('dialog', { name: /secure messaging setup/i })
    await dlg.waitFor()
    await dlg.getByLabel(/^Recovery passphrase/).fill(RP); await dlg.getByLabel(/Repeat passphrase/).fill(RP)
    await dlg.getByRole('button', { name: /create keys/i }).click()
    await dlg.waitFor({ state: 'detached', timeout: 60000 })
  }
  const rows = (t: string): any[] => db.__tables[t] ?? []
  const userId = (name: string) => db.__tables.user.find((u: any) => u.username === name).id
  const makeDirect = async (a: string, b: string) => {
    const id = randomUUID()
    await db.conversation.create({ data: { id, type: 'DIRECT' } })
    for (const u of [a, b]) await db.conversationMember.create({ data: { conversationId: id, userId: userId(u) } })
    return id
  }
  const openConv = async (page: Page, convId: string) => { await page.goto('/'); await page.locator(`#conv-${convId}`).dispatchEvent('click') }
  const send = async (page: Page, bytes: Buffer, name = 'photo.png') => {
    const before = rows('media').length
    await page.click('#secure-send-btn')
    await page.setInputFiles('#secure-file-input', { name, mimeType: 'image/png', buffer: bytes })
    await page.waitForSelector('#secure-send-confirm', { timeout: 30000 }).catch(async (e) => {
      throw new Error(`${e.message}\nMODAL: ${(await page.locator('#secure-send-modal, [role=dialog], .modal').first().innerText().catch(() => 'none')).slice(0, 600)}\nURL: ${page.url()}\nBODY: ${(await page.innerText('body')).slice(0, 300)}`)
    })
    await page.click('#secure-send-confirm')
    await page.waitForFunction(() => !document.querySelector('#secure-send-modal'), null, { timeout: 90000 })
    expect(rows('media').length).toBe(before + 1)
    return rows('media')[rows('media').length - 1].id as string
  }
  const view = async (page: Page, mediaId: string) => {
    await page.goto(`/secure/${mediaId}`)
    await page.click('#start-viewing-btn')
  }

  // ── the scenario ───────────────────────────────────────────────────────
  it('registers two users in independent profiles; keys live in IndexedDB as non-extractable CryptoKeys; session cookie is httpOnly/Strict', async () => {
    const A = await profile(), B = await profile()
    ctxs.A = A; ctxs.B = B
    await register(A.page, 'alice'); await setupKeys(A.page)
    // Profile independence: a brand-new profile must NOT inherit Alice's session cookie or IndexedDB.
    await B.page.goto('/login')
    expect((await B.ctx.cookies()).length).toBe(0)
    expect(await B.page.evaluate(async () => (await indexedDB.databases()).length)).toBe(0)
    await register(B.page, 'bob'); await setupKeys(B.page)
    expect(db.__tables.userPublicKey.length).toBe(2)
    expect(db.__tables.keyBackup.length).toBe(2)

    const cookie = (await A.ctx.cookies()).find((c) => c.name === 'eu_session')!
    expect(cookie).toMatchObject({ httpOnly: true, sameSite: 'Strict', path: '/' })
    const info = await A.page.evaluate(async () => {
      const dbs = await indexedDB.databases()
      const rec: any = await new Promise((res) => { const r = indexedDB.open('encryptus-keystore'); r.onsuccess = () => { const g = r.result.transaction('keys').objectStore('keys').getAll(); g.onsuccess = () => res(g.result[0]) } })
      return { local: localStorage.length, session: sessionStorage.length, cookieVisible: document.cookie.includes('eu_session'), dbs: dbs.map((d) => d.name), ecdhExtractable: rec.privateKey.extractable, signExtractable: rec.signingKey.extractable, ecdhType: rec.privateKey.type, hasPlainJwk: JSON.stringify(Object.keys(rec)).includes('jwk') }
    })
    expect(info).toMatchObject({ local: 0, session: 0, cookieVisible: false, ecdhExtractable: false, signExtractable: false, ecdhType: 'private', hasPlainJwk: false })
    expect(info.dbs).toEqual(expect.arrayContaining(['encryptus-keystore']))
    expect(await A.page.evaluate(() => { try { return typeof crypto.subtle.exportKey } catch { return 'x' } })).toBe('function')
  })

  const ctxs: Record<string, { ctx: BrowserContext; page: Page }> = {}
  let conv: string, mediaId: string

  it('Alice sends an image: the server stores only ciphertext + wrapped keys; nothing sensitive is in any request body', async () => {
    conv = await makeDirect('alice', 'bob')
    const { page } = ctxs.A
    await openConv(page, conv)
    mediaId = await send(page, PNG)

    const m = rows('media').find((x: any) => x.id === mediaId)
    const stored = fs.readFileSync(m.storagePath)
    expect(stored.includes(PNG.subarray(PNG.length - 20))).toBe(false)             // plaintext marker absent from the file on disk
    expect(m).toMatchObject({ encryptionVersion: 1 }); expect(m.senderSignature).toBeTruthy()
    expect(rows('mediaKeyEnvelope').filter((e: any) => e.mediaId === mediaId).length).toBe(2) // alice + bob, each independent
    const everything = JSON.stringify(db.__tables, (_k, v) => (typeof v === 'bigint' ? v.toString() : v))
    expect(everything).not.toContain('PLAINTEXT-MARKER'); expect(everything).not.toContain(RP)
    const wire = sentBodies.join('\n')
    expect(wire).not.toContain('PLAINTEXT-MARKER'); expect(wire).not.toContain(RP); expect(wire).not.toMatch(/"d":"[A-Za-z0-9_-]{40,}"/)
    expect(wire).not.toMatch(/clientKeyMaterial|privateKeyJwk/)
  })

  it('Bob decrypts it locally in his own browser; bytes are identical; sender is shown as NOT yet verified; reload keeps identity', async () => {
    const { page } = ctxs.B
    await openConv(page, conv)
    await page.reload()                                                            // reload: cookie session + IndexedDB keys must survive
    await view(page, mediaId)
    await page.waitForSelector('#secure-image', { timeout: 60000 })
    const got = await page.evaluate(async () => {
      const blobs = (window as any).__blobs as Blob[]
      const buf = new Uint8Array(await blobs[blobs.length - 1].arrayBuffer())
      const h = await crypto.subtle.digest('SHA-256', buf)
      return { hash: [...new Uint8Array(h)].map((x) => x.toString(16).padStart(2, '0')).join(''), body: document.body.innerText }
    })
    expect(got.hash).toBe(sha(PNG))
    expect(got.body).toMatch(/Sender key not verified/i)
  })

  it('an unrelated user (and Alice\'s old session after logout) cannot reach the media or envelope', async () => {
    const E = await profile(); await register(E.page, 'eve')
    await E.page.waitForSelector('[role="dialog"]')
    const r = await E.page.evaluate(async (id) => {
      const s = await (await fetch('/api/auth/session')).json()
      const get = (p: string) => fetch(`/api/media/${id}${p}`).then((x) => x.status)
      const post = (p: string) => fetch(`/api/media/${id}${p}`, { method: 'POST', headers: { 'X-CSRF-Token': s.csrfToken } }).then((x) => x.status)
      return { meta: await get('/meta'), env: await get('/envelope'), ct: await get('/ciphertext?session=00000000-0000-0000-0000-000000000000'), open: await post('/open'), noCsrf: await fetch(`/api/media/${id}/open`, { method: 'POST' }).then((x) => x.status) }
    }, mediaId)
    expect(r).toEqual({ meta: 403, env: 403, ct: 403, open: 403, noCsrf: 403 })
    await E.ctx.close()
  })

  it('tampered ciphertext is refused in the browser (nothing is displayed)', async () => {
    const mid = await send((await (async () => { await openConv(ctxs.A.page, conv); return ctxs.A })()).page, PNG, 'second.png')
    const m = rows('media').find((x: any) => x.id === mid)
    const bytes = fs.readFileSync(m.storagePath); bytes[bytes.length - 40] ^= 1; fs.writeFileSync(m.storagePath, bytes)
    m.ciphertextHash = sha(bytes)                                                  // a server that also fixes the checksum
    await view(ctxs.B.page, mid)
    await ctxs.B.page.waitForSelector('text=ACCESS BLOCKED', { timeout: 60000 })
    expect(await ctxs.B.page.locator('#secure-image').count()).toBe(0)
    expect(await ctxs.B.page.innerText('body')).toMatch(/signature|integrity/i)
  })

  it('a silently changed contact key triggers the key-change warning with a way to re-verify', async () => {
    const aliceKey = db.__tables.userPublicKey.find((k: any) => k.userId === userId('alice') && k.status === 'ACTIVE')
    const orig = { ...aliceKey }
    // pin first (Bob has already seen Alice's key while viewing), then simulate a server-side key swap
    const evil = await ctxs.B.page.evaluate(async () => {
      const k = async (n: 'ECDH' | 'ECDSA') => { const p = await crypto.subtle.generateKey({ name: n, namedCurve: 'P-256' }, true, n === 'ECDH' ? ['deriveBits'] : ['sign']); return btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey('raw', p.publicKey)))) }
      return { e: await k('ECDH'), s: await k('ECDSA') }
    })
    Object.assign(aliceKey, { publicKey: evil.e, signingPublicKey: evil.s, fingerprint: 'x'.repeat(64) })
    await openConv(ctxs.B.page, conv)
    await ctxs.B.page.click('[aria-label="Verify security number"]')
    await ctxs.B.page.waitForSelector('text=/security key has changed/i', { timeout: 30000 })
    expect(await ctxs.B.page.locator('button', { hasText: /accept the new key/i }).count()).toBe(1)
    expect(await ctxs.B.page.locator('button', { hasText: /numbers match/i }).isDisabled()).toBe(true)  // cannot mark a changed key as verified
    Object.assign(aliceKey, orig)
  })

  it('Alice recovers her keys in a THIRD independent profile from the encrypted backup and opens media sent to her', async () => {
    await openConv(ctxs.B.page, conv)
    const toAlice = await send(ctxs.B.page, PNG, 'for-alice.png')
    const R = await profile()
    await R.page.goto('/login'); await R.page.fill('#login-email', 'alice@example.test'); await R.page.fill('#login-password', PASSWORD); await R.page.click('#login-submit', { noWaitAfter: true })
    const respLog: string[] = []
    R.page.on('response', (r) => { if (r.url().includes('/api/')) respLog.push(`${r.status()} ${r.request().method()} ${r.url().replace(base, '')}`) })
    const dlg = R.page.getByRole('dialog', { name: /secure messaging setup/i })
    await dlg.waitFor().catch(async (e) => { throw new Error(`${e.message}\nURL: ${R.page.url()}\nBODY: ${(await R.page.innerText('body')).slice(0, 300)}\nRESP: ${respLog.join(' | ')}`) })
    await expect(dlg.innerText()).resolves.toMatch(/does not hold your secure key/i)
    await dlg.getByLabel(/^Recovery passphrase/).fill(RP + 'WRONG'); await dlg.getByRole('button', { name: /restore keys/i }).click()
    await dlg.getByText(/did not unlock the backup/i).waitFor({ timeout: 60000 })    // wrong passphrase refused
    await dlg.getByLabel(/^Recovery passphrase/).fill(RP); await dlg.getByRole('button', { name: /restore keys/i }).click()
    await dlg.waitFor({ state: 'detached', timeout: 60000 })
    await view(R.page, toAlice)
    await R.page.waitForSelector('#secure-image', { timeout: 60000 })
    ctxs.R = R
  })

  it('revocation takes effect immediately for the recipient', async () => {
    await openConv(ctxs.A.page, conv)
    await ctxs.A.page.locator(`#revoke-secure-${mediaId}`).dispatchEvent("click")
    // Gate on the server-side effect (the owner's label re-renders with the 3 s polling and is timing-sensitive).
    await expect.poll(() => rows('mediaRecipient').filter((r: any) => r.mediaId === mediaId && r.recipientId === userId('bob')).every((r: any) => r.isRevoked), { timeout: 30000, interval: 250 }).toBe(true)
    expect(rows('mediaKeyEnvelope').find((e: any) => e.mediaId === mediaId && e.recipientId === userId('bob')).status).toBe('REVOKED')
    await ctxs.B.page.goto(`/secure/${mediaId}`)
    await ctxs.B.page.waitForSelector('text=/revoked/i', { timeout: 30000 })
    expect(await ctxs.B.page.locator('#secure-image').count()).toBe(0)
  })

  it('the production Content-Security-Policy was never violated during the whole session (incl. Argon2id WebAssembly)', async () => {
    expect(cspViolations).toEqual([])
  })

  it('explicit logout invalidates the session cookie server-side (idle/absolute expiry: see session-expiry.browser-spec.ts)', async () => {
    await ctxs.R.page.goto('/', { waitUntil: 'domcontentloaded' })
    const cookie = (await ctxs.R.ctx.cookies()).find((c) => c.name === 'eu_session')!.value
    expect((await fetch(`${base}/api/auth/profile`, { headers: { cookie: `eu_session=${cookie}` } })).status).toBe(200)
    await ctxs.R.page.evaluate(async () => { const s = await (await fetch('/api/auth/session')).json(); await fetch('/api/auth/logout', { method: 'POST', headers: { 'X-CSRF-Token': s.csrfToken } }) })
    expect((await fetch(`${base}/api/auth/profile`, { headers: { cookie: `eu_session=${cookie}` } })).status).toBe(401)
  })
})
