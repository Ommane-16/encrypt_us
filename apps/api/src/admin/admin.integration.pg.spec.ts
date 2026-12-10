/** Workflow F on the real stack: administrators manage accounts/audit; non-admins and anonymous callers cannot; no private data is exposed. */
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { randomBytes } from 'node:crypto'
import { bootWorld, directConversation, RP, type World, type TestUser } from '../../test/http-world'

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eu-admin-it-'))
let w: World, root: TestUser, other: TestUser, alice: TestUser, bob: TestUser
const POLICY = { securityPreset: 'STANDARD', maxViews: null, maxViewingDurationSecs: 300, downloadDisabled: false, forwardDisabled: false, watermarkRequired: false, screenshotWarning: false, auditAccess: true, expirationMode: 'AFTER_SEND', expirationDate: new Date(Date.now() + 3600_000).toISOString() }
const grant = (u: TestUser, role = 'ADMIN') => w.prisma.user.update({ where: { id: u.id }, data: { role } })

beforeAll(async () => {
  process.env.TRANSFER_STORAGE_PATH = path.join(tmp, 'store')
  w = await bootWorld()
  ;[root, other, alice, bob] = await Promise.all(['root', 'other', 'alice', 'bob'].map((n) => w.user(n)))
  await grant(root); await grant(other)
}, 120_000)
afterAll(async () => { await w?.close(); fs.rmSync(tmp, { recursive: true, force: true }) })

describe('administrator access control (enforced by the backend)', () => {
  it('anonymous: 401; ordinary users: 403 on every admin route', async () => {
    const routes: Array<[string, string]> = [['GET', '/admin/overview'], ['GET', '/admin/users'], ['GET', '/admin/audit'], ['GET', '/admin/organizations'], ['GET', '/admin/health'], ['POST', '/admin/audit/verify'], ['PATCH', `/admin/users/${bob.id}/status`], ['POST', `/admin/users/${bob.id}/revoke-sessions`]]
    for (const [m, p] of routes) {
      expect((await fetch(`${w.base}${p}`, { method: m })).status, `anon ${m} ${p}`).toBe(401)
      const r = await alice.json(p, { method: m, ...(m === 'PATCH' ? { body: JSON.stringify({ isActive: false }) } : {}) })
      expect(r.status, `user ${m} ${p}`).toBe(403)
    }
    expect((await bob.json('/auth/session')).status).toBe(200) // and the forbidden PATCH did nothing
    expect((await w.prisma.user.findUnique({ where: { id: bob.id } }))!.isActive).toBe(true)
  })

  it('a role change takes effect immediately for an existing session (no re-login)', async () => {
    const t = await w.user('promoted')
    expect((await t.json('/admin/health')).status).toBe(403)
    await grant(t)
    expect((await t.json('/admin/health')).status).toBe(200)
    await grant(t, 'USER')
    expect((await t.json('/admin/health')).status).toBe(403)
  })

  it('the role cannot be set through any public API (register / profile update)', async () => {
    const r = await alice.json('/users/me', { method: 'PATCH', body: JSON.stringify({ role: 'ADMIN', name: 'x' }) })
    expect((await w.prisma.user.findUnique({ where: { id: alice.id } }))!.role).toBe('USER'); void r
    const reg = await fetch(`${w.base}/auth/register`, { method: 'POST', headers: { 'content-type': 'application/json', origin: 'http://localhost:3001', 'x-forwarded-for': '10.77.0.1' }, body: JSON.stringify({ email: 'sneaky@example.test', username: 'sneaky', password: 'correct-horse-battery', name: 's', role: 'ADMIN' }) })
    const u = await w.prisma.user.findUnique({ where: { email: 'sneaky@example.test' } })
    expect(u === null || u.role === 'USER').toBe(true); void reg
  })
})

let auditor: TestUser
describe('administration', () => {
  beforeAll(async () => { auditor = await w.user('auditor'); await grant(auditor) })
  it('overview, user list/search/pagination, organizations, health', async () => {
    const ov = (await root.json('/admin/overview')).body
    expect(ov.users.total).toBeGreaterThanOrEqual(4); expect(ov.users.admins).toBeGreaterThanOrEqual(2)
    expect(ov).toHaveProperty('storage.storedCiphertextBytes'); expect(ov.audit.events).toBeGreaterThan(0)
    const page1 = (await root.json('/admin/users?limit=2')).body
    expect(page1.users).toHaveLength(2); expect(page1.nextCursor).toBeTruthy()
    const page2 = (await root.json(`/admin/users?limit=2&cursor=${page1.nextCursor}`)).body
    expect(page2.users.every((u: any) => !page1.users.some((p: any) => p.id === u.id))).toBe(true)
    const found = (await root.json('/admin/users?search=ALICE')).body.users
    expect(found.map((u: any) => u.username)).toContain('alice')
    expect(found[0]).not.toHaveProperty('passwordHash')
    expect((await root.json('/admin/organizations')).status).toBe(200)
    expect((await root.json('/admin/health')).body.database.ok).toBe(true)
  })

  it('deactivation revokes sessions at once and blocks login; safeguards: not self, not the last admin; reactivation works; all audited', async () => {
    const victim = await w.user('victim')
    expect((await victim.json('/auth/session')).status).toBe(200)
    expect((await root.json(`/admin/users/${victim.id}/status`, { method: 'PATCH', body: JSON.stringify({ isActive: 'no' }) })).status).toBe(400)
    expect((await root.json(`/admin/users/${victim.id}/status`, { method: 'PATCH', body: JSON.stringify({ isActive: false }) })).status).toBe(200)
    expect((await victim.json('/auth/session')).status).toBe(401)
    expect((await root.json('/admin/users?search=victim')).body.users[0].isActive).toBe(false)
    expect((await root.json(`/admin/users/${victim.id}/status`, { method: 'PATCH', body: JSON.stringify({ isActive: true }) })).status).toBe(200)
    expect((await root.json('/admin/users/not-a-uuid/status', { method: 'PATCH', body: JSON.stringify({ isActive: false }) })).status).toBe(404)
    // self / last admin
    expect((await root.json(`/admin/users/${root.id}/status`, { method: 'PATCH', body: JSON.stringify({ isActive: false }) })).status).toBe(409)
    expect((await other.json(`/admin/users/${root.id}/status`, { method: 'PATCH', body: JSON.stringify({ isActive: false }) })).status).toBe(200) // allowed: 'other' remains active
    expect((await root.json('/admin/health')).status).toBe(401) // root's own sessions were revoked
    const ev = await w.prisma.auditLog.findMany({ where: { eventType: { in: ['ADMIN_USER_DEACTIVATED', 'ADMIN_USER_ACTIVATED'] } } })
    expect(ev.length).toBeGreaterThanOrEqual(3)
    await w.prisma.user.update({ where: { id: root.id }, data: { isActive: true } }) // restore for later tests
  })

  it('an administrator can never lock themselves out (self-deactivation is refused, so at least one active admin always remains)', async () => {
    const solo = await w.user('solo-admin'); await grant(solo)
    expect((await solo.json(`/admin/users/${solo.id}/status`, { method: 'PATCH', body: JSON.stringify({ isActive: false }) })).status).toBe(409)
    expect((await w.prisma.user.findUnique({ where: { id: solo.id } }))!.isActive).toBe(true)
  })

  it('audit viewer + chain verification; admin actions are in the chain', async () => {
    const ev = (await auditor.json('/admin/audit?limit=20')).body.events
    expect(ev.length).toBeGreaterThan(0); expect(ev[0].seq).toBeGreaterThan(ev[ev.length - 1].seq)
    expect(ev.every((e: any) => /^[0-9a-f]{64}$/.test(e.eventHash))).toBe(true)
    expect((await auditor.json('/admin/audit?userId=nope')).status).toBe(400)
    const v = (await auditor.json('/admin/audit/verify', { method: 'POST' })).body
    expect(v.ok).toBe(true); expect(v.scope).toMatch(/not independently anchored/)
    expect((await auditor.json('/admin/audit?type=ADMIN_AUDIT_VERIFIED')).body.events.length).toBeGreaterThanOrEqual(1)
  })

  it('security-event feed and read-only configuration (no secrets) are admin-only and accurate', async () => {
    const u = await w.user('sec-probe'); await fetch(`${w.base}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', origin: 'http://localhost:3001', 'x-forwarded-for': '10.88.0.1' }, body: JSON.stringify({ email: 'sec-probe@example.test', password: 'wrong-password-123' }) })
    for (const p of ['/admin/security-events', '/admin/config']) { expect((await u.json(p)).status).toBe(403); expect((await fetch(`${w.base}${p}`)).status).toBe(401) }
    const ev = (await auditor.json('/admin/security-events?limit=200')).body.events
    expect(ev.length).toBeGreaterThan(0); expect(ev.some((e: any) => e.eventType === 'AUTH_LOGIN_FAILED')).toBe(true)
    expect(ev.every((e: any) => ['AUTH_LOGIN_FAILED', 'AUTH_MFA_FAILED', 'AUTH_REAUTH_FAILED', 'KEY_STEP_UP_FAILED', 'ACCOUNT_DEACTIVATED', 'PASSWORD_CHANGED', 'PASSWORD_RESET_REQUESTED', 'PASSWORD_RESET_COMPLETED', 'MFA_ENABLED', 'MFA_DISABLED', 'MFA_RECOVERY_CODE_USED', 'MFA_RECOVERY_CODES_REGENERATED', 'SESSION_REVOKED', 'KEY_REVOKED', 'KEY_ROTATED', 'MEDIA_REVOKED', 'ADMIN_USER_DEACTIVATED', 'ADMIN_USER_ACTIVATED', 'ADMIN_SESSIONS_REVOKED', 'ADMIN_AUDIT_VERIFIED'].includes(e.eventType))).toBe(true)
    const cfg = (await auditor.json('/admin/config')).body
    expect(cfg.transfer.maxFileBytes).toBeGreaterThan(0); expect(cfg.auth.corsOrigins).toContain('http://localhost:3001')
    const flat = JSON.stringify(cfg)
    for (const secret of [process.env.JWT_SECRET, process.env.DATABASE_URL, process.env.SMTP_URL, process.env.MFA_ENCRYPTION_KEY].filter(Boolean) as string[]) expect(flat).not.toContain(secret)
    expect(typeof cfg.services.smtpConfigured).toBe('boolean')
  })

  it('admins cannot read private content: no filenames, ciphertext, messages or keys in any admin response', async () => {
    await alice.client.createIdentity(alice.id, RP); await bob.client.createIdentity(bob.id, RP)
    const conv = await directConversation(alice, bob)
    await alice.client.secureSend({ userId: alice.id, conversationId: conv, file: { name: 'TOP-SECRET-PLAN.pdf', type: 'application/pdf', blob: new Blob([randomBytes(50_000)]) }, policy: POLICY })
    await alice.json(`/conversations/${conv}/messages`, { method: 'POST', body: JSON.stringify({ type: 'TEXT', content: 'my private chat message' }) })
    await w.prisma.user.update({ where: { id: auditor.id }, data: { isActive: true } })
    const bodies = await Promise.all(['/admin/overview', '/admin/users?limit=200', '/admin/organizations', '/admin/audit?limit=200', '/admin/health'].map(async (p) => JSON.stringify((await auditor.json(p)).body)))
    const all = bodies.join('\n')
    for (const needle of ['TOP-SECRET-PLAN', 'my private chat message', 'wrappedKey', 'ephemeralPublicKey', 'passwordHash', 'privateKey', 'ciphertext"']) expect(all, needle).not.toContain(needle)
    // and there is simply no admin route that exposes media/messages
    for (const p of ['/admin/media', '/admin/messages', '/admin/keys']) expect((await auditor.json(p)).status).toBe(404)
    const ov = (await auditor.json('/admin/overview')).body
    expect(ov.storage.storedCiphertextBytes).toBeGreaterThan(50_000)
  })
})
