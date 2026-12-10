/**
 * Real HTTP tests: actual AppModule + actual configureApp() (helmet, CORS, trust-proxy) + actual passport strategy,
 * CSRF guard and throttler, over supertest. Persistence is the in-memory Prisma fake (see test/fake-prisma.ts).
 */
import { Test } from '@nestjs/testing'
import type { INestApplication } from '@nestjs/common'
import request from 'supertest'
import * as bcrypt from 'bcrypt'
import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { AppModule } from '../src/app.module.js'
import { PrismaService } from '../src/prisma.service.js'
import { configureApp } from '../src/app.setup.js'
import { createFakePrisma } from './fake-prisma'

const ORIGIN = 'http://localhost:3001'
const PW = 'correct-horse-battery'
let n = 0
const ip = () => `10.1.${(n >> 8) & 255}.${n++ & 255}` // unique client IP per request (via X-Forwarded-For, TRUST_PROXY_HOPS=1)

async function boot(hops = '1') {
  process.env.TRUST_PROXY_HOPS = hops
  process.env.CORS_ORIGINS = ORIGIN
  const db: any = createFakePrisma(); db.$disconnect = async () => {}
  const mod = await Test.createTestingModule({ imports: [AppModule] }).overrideProvider(PrismaService).useValue(db).compile()
  const app = mod.createNestApplication(); configureApp(app); await app.init()
  return { app, db, http: () => app.getHttpServer() }
}
const cookieOf = (res: request.Response) => (res.headers['set-cookie'] as unknown as string[] | undefined)?.[0]
const pair = (c?: string) => (c ? c.split(';')[0] : '')

describe('browser authentication over HTTP', () => {
  let app: INestApplication, db: any, http: () => any
  const api = (m: 'get' | 'post' | 'delete', path: string) => (request(http()) as any)[m](`/api${path}`).set('X-Forwarded-For', ip())
  const register = async (name = 'alice') => {
    const r = await api('post', '/auth/register').set('Origin', ORIGIN).send({ email: `${name}@example.test`, username: name, password: PW, name })
    return { res: r, cookie: pair(cookieOf(r)), csrf: r.body.csrfToken as string, id: r.body.user?.id as string }
  }
  const login = async (email: string, password = PW) => {
    const r = await api('post', '/auth/login').set('Origin', ORIGIN).send({ email, password })
    return { res: r, cookie: pair(cookieOf(r)), csrf: r.body.csrfToken as string }
  }
  const authed = (m: 'get' | 'post' | 'delete', path: string, s: { cookie: string; csrf?: string }, o: { origin?: string | null } = {}) => {
    let r = api(m, path).set('Cookie', s.cookie)
    if (o.origin !== null) r = r.set('Origin', o.origin ?? ORIGIN)
    return s.csrf ? r.set('X-CSRF-Token', s.csrf) : r
  }

  beforeEach(async () => { delete process.env.COOKIE_SECURE; delete process.env.ALLOW_BEARER_AUTH; ({ app, db, http } = await boot()) })
  afterEach(async () => { await app.close() })

  it('register sets an httpOnly SameSite=Strict cookie; the token is never in the JSON body', async () => {
    const { res } = await register()
    expect(res.status).toBe(201)
    const c = cookieOf(res)!
    expect(c).toMatch(/^eu_session=/); expect(c).toMatch(/HttpOnly/i); expect(c).toMatch(/SameSite=Strict/i); expect(c).toMatch(/Path=\//)
    expect(c).not.toMatch(/Secure/i) // dev over http
    expect(JSON.stringify(res.body)).not.toMatch(/access_token|eyJ/)
    expect(res.body.csrfToken).toMatch(/^[A-Za-z0-9_-]{40,}$/)
    expect(res.headers['cache-control']).toBe('no-store')
    expect(db.__tables.user[0].passwordHash).toMatch(/^\$argon2id\$/)
  })

  it('production cookies: __Host- prefix + Secure', async () => {
    process.env.COOKIE_SECURE = 'true'
    const { res } = await register('prodcookie')
    const c = cookieOf(res)!
    expect(c).toMatch(/^__Host-eu_session=/); expect(c).toMatch(/; Secure/i); expect(c).toMatch(/HttpOnly/i); expect(c).not.toMatch(/Domain=/i)
  })

  it('protected routes need the cookie; Authorization: Bearer is ignored unless explicitly enabled; forged tokens fail', async () => {
    const a = await register()
    expect((await authed('get', '/auth/profile', a)).status).toBe(200)
    expect((await api('get', '/auth/profile')).status).toBe(401)
    const jwt = a.cookie.split('=')[1]
    expect((await api('get', '/auth/profile').set('Authorization', `Bearer ${jwt}`)).status).toBe(401)
    process.env.ALLOW_BEARER_AUTH = 'true'
    expect((await api('get', '/auth/profile').set('Authorization', `Bearer ${jwt}`)).status).toBe(200)
    delete process.env.ALLOW_BEARER_AUTH
    const forged = require('jsonwebtoken').sign({ sub: a.id, sid: 'x' }, 'attacker-secret')
    expect((await api('get', '/auth/profile').set('Cookie', `eu_session=${forged}`)).status).toBe(401)
    const realSigButNoSession = require('jsonwebtoken').sign({ sub: a.id, sid: 'nonexistent' }, 'development-secret-key-do-not-use-in-production')
    expect((await api('get', '/auth/profile').set('Cookie', `eu_session=${realSigButNoSession}`)).status).toBe(401)
  })

  describe('CSRF / Origin enforcement on state-changing requests', () => {
    it('rejects missing token, wrong token, missing Origin, foreign Origin and cross-site fetch metadata', async () => {
      const a = await register()
      expect((await authed('post', '/auth/logout-all', { cookie: a.cookie })).status).toBe(403)                       // no token
      expect((await authed('post', '/auth/logout-all', { cookie: a.cookie, csrf: 'wrong' + a.csrf })).status).toBe(403)
      expect((await authed('post', '/auth/logout-all', a, { origin: null })).status).toBe(403)                       // no Origin
      expect((await authed('post', '/auth/logout-all', a, { origin: 'https://evil.example' })).status).toBe(403)
      expect((await authed('post', '/auth/logout-all', a).set('Sec-Fetch-Site', 'cross-site').set('Origin', 'https://evil.example')).status).toBe(403)
      expect((await authed('get', '/auth/profile', a)).status).toBe(200) // session untouched by the failed attempts
    })
    it('a different session\'s token is not accepted', async () => {
      const a = await register('alice'), b = await register('bob')
      expect((await authed('post', '/auth/logout-all', { cookie: a.cookie, csrf: b.csrf })).status).toBe(403)
    })
    it('safe methods need no token; login/register with a foreign Origin are refused', async () => {
      const a = await register()
      expect((await authed('get', '/auth/sessions', { cookie: a.cookie })).status).toBe(200)
      const r = await api('post', '/auth/login').set('Origin', 'https://evil.example').send({ email: 'alice@example.test', password: PW })
      expect(r.status).toBe(403)
    })
  })

  it('logout revokes the session server-side: the stolen cookie stops working immediately', async () => {
    const a = await register()
    const out = await authed('post', '/auth/logout', a)
    expect(out.status).toBe(200); expect(cookieOf(out)).toMatch(/eu_session=;/)
    expect((await authed('get', '/auth/profile', a)).status).toBe(401)
    expect(db.__tables.session[0].revokedReason).toBe('LOGOUT')
  })

  it('idle timeout and absolute expiry are enforced from the database', async () => {
    const a = await register(), b = await register('bob')
    db.__tables.session.find((s: any) => s.userId === a.id).lastSeenAt = new Date(Date.now() - 31 * 60_000)
    expect((await authed('get', '/auth/profile', a)).status).toBe(401)
    expect(db.__tables.session.find((s: any) => s.userId === a.id).revokedReason).toBe('IDLE_TIMEOUT')
    db.__tables.session.find((s: any) => s.userId === b.id).expiresAt = new Date(Date.now() - 1000)
    expect((await authed('get', '/auth/profile', b)).status).toBe(401)
  })

  describe('login protection', () => {
    it('unknown email and wrong password are indistinguishable', async () => {
      await register()
      const a = await login('alice@example.test', 'wrong-password-1'), b = await login('nobody@example.test', 'wrong-password-1')
      expect(a.res.status).toBe(401); expect(b.res.status).toBe(401)
      expect(a.res.body).toEqual(b.res.body)
      expect(JSON.stringify(db.__tables.auditLog)).not.toContain('nobody@example.test') // attempted email is not logged
    })
    it('5 failures lock the account (even the right password fails), with a persisted audit trail; success after expiry resets', async () => {
      await register()
      for (let i = 0; i < 5; i++) expect((await login('alice@example.test', 'wrong-password-' + i)).res.status).toBe(401)
      const u = db.__tables.user[0]
      expect(u.failedLogins).toBe(5); expect(new Date(u.lockedUntil).getTime()).toBeGreaterThan(Date.now())
      expect((await login('alice@example.test', PW)).res.status).toBe(401)
      expect(db.__tables.auditLog.filter((e: any) => e.eventType === 'AUTH_LOGIN_FAILED').length).toBe(6)
      u.lockedUntil = new Date(Date.now() - 1000)
      const ok = await login('alice@example.test', PW)
      expect(ok.res.status).toBe(200); expect(db.__tables.user[0].failedLogins).toBe(0)
    })
    it('per-IP throttling returns 429 after the route limit', async () => {
      await register()
      const fixed = '203.0.113.99'; let last = 0
      for (let i = 0; i < 12; i++) last = (await (request(http()) as any).post('/api/auth/login').set('X-Forwarded-For', fixed).set('Origin', ORIGIN).send({ email: 'alice@example.test', password: 'x'.repeat(12) + i })).status
      expect(last).toBe(429)
    })
    it('legacy bcrypt passwords still work and are transparently upgraded to Argon2id', async () => {
      const hash = await bcrypt.hash('password123', 10)
      await db.user.create({ data: { id: 'legacy', email: 'old@example.test', username: 'old', name: 'Old', passwordHash: hash } })
      expect((await login('old@example.test', 'password123')).res.status).toBe(200)
      expect(db.__tables.user.find((u: any) => u.id === 'legacy').passwordHash).toMatch(/^\$argon2id\$/)
      expect((await login('old@example.test', 'password123')).res.status).toBe(200)
    })
    it('weak / over-long credentials are rejected', async () => {
      for (const password of ['short', 'password123', 'aaaaaaaaaaaa', 'x'.repeat(200)]) {
        const r = await api('post', '/auth/register').set('Origin', ORIGIN).send({ email: 'w@example.test', username: 'weak', password, name: 'W' })
        expect(r.status).toBe(400)
      }
    })
  })

  describe('session lifecycle', () => {
    it('password change requires the current password, revokes ALL other sessions, rotates the cookie', async () => {
      const a = await register(); const b = await login('alice@example.test')
      expect((await authed('post', '/auth/change-password', a).send({ currentPassword: 'nope-nope-nope', newPassword: 'a-brand-new-passphrase' })).status).toBe(401)
      expect((await authed('post', '/auth/change-password', a).send({ currentPassword: PW, newPassword: 'weak' })).status).toBe(400)
      const ch = await authed('post', '/auth/change-password', a).send({ currentPassword: PW, newPassword: 'a-brand-new-passphrase' })
      expect(ch.status).toBe(200)
      const fresh = { cookie: pair(cookieOf(ch)), csrf: ch.body.csrfToken }
      expect((await authed('get', '/auth/profile', a)).status).toBe(401)   // the session that changed it
      expect((await authed('get', '/auth/profile', b)).status).toBe(401)   // other devices
      expect((await authed('get', '/auth/profile', fresh)).status).toBe(200)
      expect((await login('alice@example.test', PW)).res.status).toBe(401)
      expect((await login('alice@example.test', 'a-brand-new-passphrase')).res.status).toBe(200)
    })
    it('users can list and revoke their own sessions, not others\'', async () => {
      const a = await register('alice'), a2 = await login('alice@example.test'), b = await register('bob')
      const list = await authed('get', '/auth/sessions', a)
      expect(list.body).toHaveLength(2); expect(list.body.filter((s: any) => s.current)).toHaveLength(1)
      const other = list.body.find((s: any) => !s.current)
      expect((await authed('delete', `/auth/sessions/${other.id}`, b)).status).toBe(404)
      expect((await authed('delete', `/auth/sessions/${other.id}`, a)).status).toBe(200)
      expect((await authed('get', '/auth/profile', a2)).status).toBe(401)
    })
    it('deactivation (password required) kills every session and blocks login', async () => {
      const a = await register(), b = await login('alice@example.test')
      expect((await authed('post', '/auth/deactivate', a).send({ password: 'wrong-password' })).status).toBe(401)
      expect((await authed('post', '/auth/deactivate', a).send({ password: PW })).status).toBe(200)
      expect((await authed('get', '/auth/profile', b)).status).toBe(401)
      expect((await login('alice@example.test')).res.status).toBe(401)
    })
    it('GET /auth/session returns the CSRF token for SPA boot after reload', async () => {
      const a = await register()
      const s = await authed('get', '/auth/session', { cookie: a.cookie })
      expect(s.status).toBe(200); expect(s.body.csrfToken).toBe(a.csrf); expect(s.body.user.email).toBe('alice@example.test')
      expect(s.headers['cache-control']).toBe('no-store')
    })
  })

  describe('transport configuration', () => {
    it('CORS reflects only allow-listed origins, with credentials; foreign origins get no CORS headers', async () => {
      const ok = await api('get', '/auth/session').set('Origin', ORIGIN)
      expect(ok.headers['access-control-allow-origin']).toBe(ORIGIN); expect(ok.headers['access-control-allow-credentials']).toBe('true')
      const bad = await api('get', '/auth/session').set('Origin', 'https://evil.example')
      expect(bad.headers['access-control-allow-origin']).toBeUndefined()
      const pre = await (request(http()) as any).options('/api/auth/login').set('Origin', 'https://evil.example').set('Access-Control-Request-Method', 'POST')
      expect(pre.headers['access-control-allow-origin']).toBeUndefined()
    })
    it('security headers: locked-down CSP, no sniffing/framing, no referrer, no X-Powered-By', async () => {
      const r = await api('get', '/auth/session')
      expect(r.headers['content-security-policy']).toContain("default-src 'none'"); expect(r.headers['content-security-policy']).toContain("frame-ancestors 'none'")
      expect(r.headers['x-content-type-options']).toBe('nosniff'); expect(r.headers['referrer-policy']).toBe('no-referrer')
      expect(r.headers['x-powered-by']).toBeUndefined()
    })
  })
})

describe('client IP handling', () => {
  it('X-Forwarded-For is ignored when no trusted proxy is configured (audit IP cannot be spoofed)', async () => {
    const { app, db, http } = await boot('0')
    await (request(http()) as any).post('/api/auth/register').set('X-Forwarded-For', '6.6.6.6').set('Origin', ORIGIN).send({ email: 'ip@example.test', username: 'ipuser', password: PW, name: 'IP' })
    const ev = db.__tables.auditLog.find((e: any) => e.eventType === 'USER_REGISTERED')
    expect(ev.ipAddress).not.toBe('6.6.6.6'); await app.close()
  })
  it('with TRUST_PROXY_HOPS=1 the proxy-appended client IP is used', async () => {
    const { app, db, http } = await boot('1')
    await (request(http()) as any).post('/api/auth/register').set('X-Forwarded-For', '198.51.100.23').set('Origin', ORIGIN).send({ email: 'ip2@example.test', username: 'ipuser2', password: PW, name: 'IP' })
    expect(db.__tables.auditLog.find((e: any) => e.eventType === 'USER_REGISTERED').ipAddress).toBe('198.51.100.23'); await app.close()
  })
})

describe('health endpoints', () => {
  it('liveness and readiness are public, unthrottled, and expose no internals; readiness fails when the database is down', async () => {
    const { app, db, http } = await boot('1')
    const live = await (request(http()) as any).get('/api/health').set('X-Forwarded-For', '203.0.113.50')
    expect(live.status).toBe(200)
    db.$queryRawUnsafe = async () => [{ '?column?': 1 }]
    const ok = await (request(http()) as any).get('/api/health/ready').set('X-Forwarded-For', '203.0.113.50')
    expect(ok.status).toBe(200); expect(ok.body).toEqual({ status: 'ready' })
    db.$queryRawUnsafe = async () => { throw new Error('connection refused to 10.0.0.5:5432 as encryptus_app') }
    const down = await (request(http()) as any).get('/api/health/ready').set('X-Forwarded-For', '203.0.113.50')
    expect(down.status).toBe(503); expect(JSON.stringify(down.body)).not.toMatch(/10\.0\.0\.5|encryptus_app|refused/)
    await app.close()
  })
})
