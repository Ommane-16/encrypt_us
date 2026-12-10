import { it, expect } from 'vitest'
import { Test } from '@nestjs/testing'
import express from 'express'
import * as path from 'path'
import * as fs from 'fs'
import * as os from 'os'
import * as net from 'net'
import { chromium as pw } from 'playwright-core'
import sparticuz from '@sparticuz/chromium'
import { createFakePrisma } from '../fake-prisma'

const DIST = path.join(__dirname, '..', '..', '..', 'web', 'dist')
it('an expired server session sends the browser to the login page (focused diagnostic)', async () => {
  const port = await new Promise<number>((res) => { const s = net.createServer().listen(0, () => { const p = (s.address() as net.AddressInfo).port; s.close(() => res(p)) }) })
  const base = `http://localhost:${port}`
  process.env.CORS_ORIGINS = base; process.env.TRUST_PROXY_HOPS = '1'; delete process.env.COOKIE_SECURE
  process.env.MEDIA_STORAGE_PATH = fs.mkdtempSync(path.join(os.tmpdir(), 'encryptus-exp-'))
  const db: any = createFakePrisma(); db.$disconnect = async () => {}
  const { AppModule } = await import('../../src/app.module.js'); const { PrismaService } = await import('../../src/prisma.service.js'); const { configureApp } = await import('../../src/app.setup.js')
  const mod = await Test.createTestingModule({ imports: [AppModule] }).overrideProvider(PrismaService).useValue(db).compile()
  const app = mod.createNestApplication(); const http = app.getHttpAdapter().getInstance()
  const csp = /add_header Content-Security-Policy "([^"]+)" always;/.exec(fs.readFileSync(path.join(DIST, '..', 'nginx.conf'), 'utf8'))![1]
  http.use((_q: any, r: any, n: any) => { r.setHeader('Content-Security-Policy', csp); n() }); http.use(express.static(DIST))
  http.use((req: any, res: any, next: any) => (req.method === 'GET' && !req.path.startsWith('/api') ? res.sendFile(path.join(DIST, 'index.html')) : next()))
  configureApp(app); await app.init(); await app.listen(port)
  const b = await pw.launch({ executablePath: await sparticuz.executablePath(), args: [...sparticuz.args.filter((a: string) => !/disable-web-security|allow-running-insecure|disable-site-isolation|disable-features=.*(IsolateOrigins|site-per-process)|single-process|no-zygote/.test(a)), '--no-sandbox'], headless: true })
  try {
    const ctx = await b.newContext({ baseURL: base }); await ctx.setExtraHTTPHeaders({ 'X-Forwarded-For': '198.51.100.77' })
    const page = await ctx.newPage()
    await page.goto('/register')
    await page.fill('#reg-name', 'bob'); await page.fill('#reg-username', 'bob'); await page.fill('#reg-email', 'bob@example.test'); await page.fill('#reg-password', 'correct-horse-battery'); await page.fill('#reg-confirm', 'correct-horse-battery')
    await page.click('#register-submit', { noWaitAfter: true })
    const dlg = page.getByRole('dialog', { name: /secure messaging setup/i }); await dlg.waitFor()
    await dlg.getByLabel(/^Recovery passphrase/).fill('correct horse battery staple'); await dlg.getByLabel(/Repeat passphrase/).fill('correct horse battery staple')
    await dlg.getByRole('button', { name: /create keys/i }).click(); await dlg.waitFor({ state: 'detached', timeout: 60000 })

    for (const s of db.__tables.session) s.lastSeenAt = new Date(Date.now() - 31 * 60_000)   // idle > 30 min
    const log: string[] = []
    const fresh = await ctx.newPage()
    fresh.on('response', (r) => { if (r.url().includes('/api/')) log.push(`${r.status()} ${r.request().method()} ${r.url().replace(base, '')}`) })
    const t = Date.now()
    await fresh.goto('/', { waitUntil: 'domcontentloaded', timeout: 30000 }).catch((e) => log.push('GOTO-ERR ' + String(e.message).split('\n')[0]))
    log.push(`goto took ${Date.now() - t}ms`)
    await fresh.waitForURL(/\/login$/, { timeout: 15000 }).catch(() => log.push('NO-LOGIN-REDIRECT'))
    console.log('EXPIRY-DIAG', JSON.stringify({ url: fresh.url(), log, body: (await fresh.innerText('body').catch(() => '')).slice(0, 200) }))
    expect(fresh.url()).toMatch(/\/login$/)
  } finally { await b.close(); await app.close() }
}, 240000)
