/** REAL stack: HTTP -> Nest AppModule -> Prisma Client (pg adapter) -> PostgreSQL. No mocks, no fakes. */
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import request from 'supertest'
import { bootRealApp } from '../../test/prisma-harness'

const ORIGIN = 'http://localhost:3001', PW = 'correct-horse-battery'
let n = 0
const ip = () => `10.9.${(n >> 8) & 255}.${n++ & 255}`

describe('authentication on the real stack', () => {
  let app: any, pool: any, http: () => any
  const q = (sql: string, ...p: any[]) => pool.query(sql, p).then((r: any) => r.rows)
  const call = (m: 'get' | 'post' | 'delete', path: string, s?: { cookie: string; csrf?: string }) => {
    let r = (request(http()) as any)[m](`/api${path}`).set('X-Forwarded-For', ip()).set('Origin', ORIGIN)
    if (s?.cookie) r = r.set('Cookie', s.cookie)
    return s?.csrf ? r.set('X-CSRF-Token', s.csrf) : r
  }
  const register = async (name: string) => { const r = await call('post', '/auth/register').send({ email: `${name}@example.test`, username: name, password: PW, name }); return { r, cookie: (r.headers['set-cookie']?.[0] ?? '').split(';')[0], csrf: r.body.csrfToken, id: r.body.user?.id } }
  const login = async (email: string, password = PW) => { const r = await call('post', '/auth/login').send({ email, password }); return { r, cookie: (r.headers['set-cookie']?.[0] ?? '').split(';')[0], csrf: r.body.csrfToken } }

  beforeAll(async () => { ({ app, pool, http } = await bootRealApp()) })
  afterAll(async () => { await app?.close(); await pool?.end() })

  it('register persists a user (Argon2id) + session + a chained audit event; the real DB, not a fake', async () => {
    const a = await register('alice')
    expect(a.r.status).toBe(201)
    expect((await q(`SELECT "passwordHash" h FROM "User" WHERE id=$1`, a.id))[0].h).toMatch(/^\$argon2id\$/)
    expect((await q(`SELECT count(*)::int n FROM "Session" WHERE "userId"=$1 AND "revokedAt" IS NULL`, a.id))[0].n).toBe(1)
    expect((await q(`SELECT count(*)::int n FROM "AuditLog" WHERE "eventType"='USER_REGISTERED'`))[0].n).toBe(1)
    expect((await call('get', '/auth/profile', a)).status).toBe(200)
  })
  it('CSRF + logout: state change needs the token; logout revokes in the database; the old cookie dies', async () => {
    const b = await register('bob')
    expect((await call('post', '/auth/logout', { cookie: b.cookie })).status).toBe(403)
    expect((await call('post', '/auth/logout', b)).status).toBe(200)
    expect((await q(`SELECT "revokedReason" r FROM "Session" WHERE "userId"=$1`, b.id))[0].r).toBe('LOGOUT')
    expect((await call('get', '/auth/profile', b)).status).toBe(401)
  })
  it('lockout uses atomic increments: 20 concurrent bad logins lock the account; correct password is refused until the lock expires', async () => {
    const c = await register('carol')
    await Promise.all(Array.from({ length: 20 }, (_, i) => call('post', '/auth/login').send({ email: 'carol@example.test', password: 'wrong-password-' + i })))
    const u = (await q(`SELECT "failedLogins" f, "lockedUntil" l FROM "User" WHERE id=$1`, c.id))[0]
    expect(u.f).toBeGreaterThanOrEqual(5); expect(new Date(u.l).getTime()).toBeGreaterThan(Date.now())
    expect((await login('carol@example.test')).r.status).toBe(401)
    await q(`UPDATE "User" SET "lockedUntil" = now() - interval '1 second' WHERE id=$1`, c.id)
    expect((await login('carol@example.test')).r.status).toBe(200)
    expect((await q(`SELECT "failedLogins" f FROM "User" WHERE id=$1`, c.id))[0].f).toBe(0)
  })
  it('10 simultaneous logins create 10 independent sessions; idle expiry is enforced from the database', async () => {
    const d = await register('dave')
    const all = await Promise.all(Array.from({ length: 10 }, () => login('dave@example.test')))
    expect(all.every((x) => x.r.status === 200)).toBe(true)
    expect((await q(`SELECT count(*)::int n FROM "Session" WHERE "userId"=$1`, d.id))[0].n).toBe(11)
    await q(`UPDATE "Session" SET "lastSeenAt" = now() - interval '31 minutes' WHERE id = (SELECT id FROM "Session" WHERE "userId"=$1 ORDER BY "createdAt" DESC LIMIT 1)`, d.id)
    let expired = 0
    for (const x of all) if ((await call('get', '/auth/profile', x)).status === 401) expired++
    expect(expired).toBe(1)
    expect((await q(`SELECT "revokedReason" r FROM "Session" WHERE "revokedReason"='IDLE_TIMEOUT' AND "userId"=$1`, d.id)).length).toBe(1)
  })
  it('password change revokes every other session', async () => {
    const e = await register('erin'); const e2 = await login('erin@example.test')
    expect((await call('post', '/auth/change-password', e).send({ currentPassword: PW, newPassword: 'a-brand-new-passphrase' })).status).toBe(200)
    expect((await call('get', '/auth/profile', e)).status).toBe(401); expect((await call('get', '/auth/profile', e2)).status).toBe(401)
    expect((await login('erin@example.test', 'a-brand-new-passphrase')).r.status).toBe(200)
  })
  it('account deactivation kills sessions and login; readiness reports the real database', async () => {
    const f = await register('frank')
    expect((await call('post', '/auth/deactivate', f).send({ password: PW })).status).toBe(200)
    expect((await login('frank@example.test')).r.status).toBe(401)
    const ready = await call('get', '/health/ready'); expect(ready.status).toBe(200); expect(ready.body).toEqual({ status: 'ready' })
  })
  it('every audit event written through Prisma is chained and verifies', async () => {
    expect((await q(`SELECT count(*)::int n FROM audit_verify_chain()`))[0].n).toBe(0)
    expect((await q(`SELECT count(*)::int n FROM "AuditLog" WHERE seq IS NULL`))[0].n).toBe(0)
    expect((await q(`SELECT count(*)::int n FROM "AuditLog"`))[0].n).toBeGreaterThan(20)
  })
})
