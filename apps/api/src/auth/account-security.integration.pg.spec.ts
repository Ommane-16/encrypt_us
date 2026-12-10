/** Email verification, password reset and TOTP MFA on the real stack (real PostgreSQL, real cookies/CSRF, real HTTP). */
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { bootWorld, RP, ORIGIN, PASSWORD, type World, type TestUser } from '../../test/http-world'
import { Mailer } from './mailer'
import { hotp, stepAt, unbase32, readChallenge, signChallenge, openSecret } from './totp'

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eu-sec-it-'))
let w: World, mail: Mailer, ip = 0
const xff = () => `10.55.${(ip >> 8) & 255}.${ip++ & 255}`
const post = async (p: string, body: unknown, headers: Record<string, string> = {}) => {
  const r = await fetch(`${w.base}${p}`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN, 'x-forwarded-for': xff(), ...headers }, body: JSON.stringify(body) })
  const t = await r.text(); let b: any = t; try { b = JSON.parse(t) } catch { /* text */ }
  return { status: r.status, body: b, cookie: (r.headers.getSetCookie()[0] || '').split(';')[0] }
}
const tokenFrom = (to: string, subjectPart: string) => {
  const m = [...mail.outbox].reverse().find((x) => x.to === to && x.subject.includes(subjectPart)); if (!m) throw new Error(`no mail "${subjectPart}" to ${to}`)
  return /#token=([\w-]+)/.exec(m.text)![1]
}
const login = (email: string, password = PASSWORD) => post('/auth/login', { email, password })
const code = (secretB32: string, delta = 0) => hotp(unbase32(secretB32), stepAt() + delta)

beforeAll(async () => { process.env.TRANSFER_STORAGE_PATH = path.join(tmp, 's'); w = await bootWorld(); mail = w.app.get(Mailer) }, 120_000)
afterAll(async () => { await w?.close(); fs.rmSync(tmp, { recursive: true, force: true }) })

describe('email verification', () => {
  it('registration sends a link (token in the fragment); verification is single-use and gates organization invitations', async () => {
    const u = await w.user('vera'); const addr = 'vera@example.test'
    await new Promise((r) => setTimeout(r, 100))
    const mine = mail.outbox.filter((m) => m.to === addr); expect(mine.length).toBeGreaterThanOrEqual(1)
    expect(mine[0].text).toMatch(/\/verify-email#token=[\w-]{40,}/)
    expect((await w.prisma.user.findUnique({ where: { id: u.id } }))!.isVerified).toBe(false)
    // the database holds only a hash of the token
    const tok = tokenFrom(addr, 'Verify')
    expect(JSON.stringify(await w.prisma.authToken.findMany({ where: { userId: u.id } }))).not.toContain(tok)

    // organization invitations need a verified address
    const owner = await w.user('orgowner'); await w.prisma.user.update({ where: { id: owner.id }, data: { isVerified: true } })
    const org = (await owner.json('/organizations', { method: 'POST', body: JSON.stringify({ name: 'Verify Org' }) })).body.id
    const inv = (await owner.json(`/organizations/${org}/invitations`, { method: 'POST', body: JSON.stringify({ email: addr, role: 'MEMBER' }) })).body
    expect((await u.json(`/organizations/invitations/${inv.id}/accept`, { method: 'POST' })).status).toBe(403)

    expect((await post('/auth/email/verify', { token: 'x'.repeat(43) })).status).toBe(400)
    expect((await post('/auth/email/verify', { token: 12 })).status).toBe(400)
    expect((await post('/auth/email/verify', { token: tok })).status).toBe(200)
    expect((await post('/auth/email/verify', { token: tok })).status).toBe(400) // single use
    expect((await w.prisma.user.findUnique({ where: { id: u.id } }))!.isVerified).toBe(true)
    expect((await u.json(`/organizations/invitations/${inv.id}/accept`, { method: 'POST' })).status).toBe(200)
    expect((await u.json('/auth/email/send-verification', { method: 'POST' })).body).toMatchObject({ alreadyVerified: true })
  })

  it('a newer token invalidates the older one; expired tokens fail; resend is rate-limited', async () => {
    const u = await w.user('walt'); const addr = 'walt@example.test'; await new Promise((r) => setTimeout(r, 100))
    const t1 = tokenFrom(addr, 'Verify')
    expect((await u.json('/auth/email/send-verification', { method: 'POST' })).status).toBe(200)
    const t2 = tokenFrom(addr, 'Verify'); expect(t2).not.toBe(t1)
    expect((await post('/auth/email/verify', { token: t1 })).status).toBe(400)
    await w.prisma.authToken.updateMany({ where: { userId: u.id, usedAt: null }, data: { expiresAt: new Date(Date.now() - 1000) } })
    expect((await post('/auth/email/verify', { token: t2 })).status).toBe(400)
    let last = 200; for (let i = 0; i < 6 && last === 200; i++) last = (await u.json('/auth/email/send-verification', { method: 'POST' })).status
    expect([409, 429]).toContain(last)
  })
})

describe('password reset', () => {
  it('no account enumeration; weak password does not burn the token; reset revokes sessions, keeps E2EE keys intact, is single-use', async () => {
    const u = await w.user('rita'); const addr = 'rita@example.test'
    await u.client.createIdentity(u.id, RP)
    const backupBefore = JSON.stringify((await u.json('/keys/backup')).body)
    const unknown = await post('/auth/password/forgot', { email: 'nobody@example.test' }), known = await post('/auth/password/forgot', { email: addr })
    expect(unknown.status).toBe(202); expect(known.status).toBe(202); expect(unknown.body).toEqual(known.body)
    expect(mail.outbox.some((m) => m.to === 'nobody@example.test')).toBe(false)
    const tok = tokenFrom(addr, 'Reset')
    expect((await post('/auth/password/reset', { token: tok, newPassword: 'short' })).status).toBe(400)
    expect((await post('/auth/password/reset', { token: tok, newPassword: PASSWORD })).status).toBe(200) // …token was not consumed by the failure; (same password is acceptable by policy)
    expect((await post('/auth/password/reset', { token: tok, newPassword: 'another-long-passphrase-9' })).status).toBe(400) // single use
    const NEW = 'brand-new-horse-battery-42'
    await post('/auth/password/forgot', { email: addr }); const t2 = tokenFrom(addr, 'Reset')
    expect((await post('/auth/password/reset', { token: t2, newPassword: NEW })).status).toBe(200)
    expect((await u.json('/auth/session')).status).toBe(401) // every existing session revoked
    expect((await login(addr, PASSWORD)).status).toBe(401)
    const ok = await login(addr, NEW); expect(ok.status).toBe(200); expect(ok.cookie).toMatch(/=/)
    // the E2EE key backup (protected by the recovery passphrase) is untouched and still readable by the owner
    const again = await w.user('rita-probe'); void again
    const cookieHdr = { cookie: ok.cookie, origin: ORIGIN, 'x-csrf-token': ok.body.csrfToken, 'x-forwarded-for': xff() }
    const backupAfter = await (await fetch(`${w.base}/keys/backup`, { headers: cookieHdr })).text()
    expect(backupAfter).toBe(backupBefore)
    expect(JSON.stringify(await w.prisma.auditLog.findMany({ where: { userId: u.id, eventType: { startsWith: 'PASSWORD_RESET' } } }))).toContain('PASSWORD_RESET_COMPLETED')
  })

  it('expired reset links are refused', async () => {
    const u = await w.user('ruth'); await post('/auth/password/forgot', { email: 'ruth@example.test' })
    const tok = tokenFrom('ruth@example.test', 'Reset')
    await w.prisma.authToken.updateMany({ where: { userId: u.id, purpose: 'PASSWORD_RESET' }, data: { expiresAt: new Date(Date.now() - 1000) } })
    expect((await post('/auth/password/reset', { token: tok, newPassword: 'brand-new-horse-battery-42' })).status).toBe(400)
  })
})

describe('TOTP MFA', () => {
  it('setup → enable → MFA login (no cookie before the second factor) → replay, recovery codes, lockout, disable', async () => {
    const u = await w.user('mona'); const addr = 'mona@example.test'
    expect((await u.json('/auth/mfa/status')).body).toEqual({ enabled: false, pendingSetup: false, recoveryCodesLeft: 0 })
    expect((await u.json('/auth/mfa/setup', { method: 'POST', body: JSON.stringify({ password: 'wrong-password-123' }) })).status).toBe(401)
    const setup = (await u.json('/auth/mfa/setup', { method: 'POST', body: JSON.stringify({ password: PASSWORD }) })).body
    expect(setup.secret).toMatch(/^[A-Z2-7]{32}$/); expect(setup.otpauthUri).toMatch(/^otpauth:\/\/totp\/EncryptUs:/)
    // the secret is encrypted at rest
    const row: any = await w.prisma.user.findUnique({ where: { id: u.id } })
    expect(row.totpSecretEnc).not.toContain(setup.secret); expect(openSecret(row.totpSecretEnc).equals(unbase32(setup.secret))).toBe(true)
    expect((await u.json('/auth/mfa/enable', { method: 'POST', body: JSON.stringify({ code: '000000' }) })).status).toBe(400)
    const en = (await u.json('/auth/mfa/enable', { method: 'POST', body: JSON.stringify({ code: code(setup.secret) }) })).body
    expect(en.enabled).toBe(true); expect(en.recoveryCodes).toHaveLength(10); expect(new Set(en.recoveryCodes).size).toBe(10)
    expect(JSON.stringify(await w.prisma.mfaRecoveryCode.findMany({ where: { userId: u.id } }))).not.toContain(en.recoveryCodes[0]) // only hashes stored
    expect((await u.json('/auth/mfa/status')).body).toMatchObject({ enabled: true, recoveryCodesLeft: 10 })
    expect((await u.json('/auth/mfa/setup', { method: 'POST', body: JSON.stringify({ password: PASSWORD }) })).status).toBe(409)

    // login now needs the second factor; no session cookie is issued by the password step
    const step1 = await login(addr)
    expect(step1.status).toBe(200); expect(step1.body.mfaRequired).toBe(true); expect(step1.cookie).toBe(''); expect(step1.body.csrfToken).toBeUndefined()
    expect(readChallenge(step1.body.mfaToken)).toBe(u.id)
    expect((await post('/auth/mfa/verify', { mfaToken: step1.body.mfaToken, code: '123456' })).status).toBe(401)
    expect((await post('/auth/mfa/verify', { mfaToken: 'garbage', code: code(setup.secret, 1) })).status).toBe(401)
    expect((await post('/auth/mfa/verify', { mfaToken: signChallenge(u.id, -1), code: code(setup.secret, 1) })).status).toBe(401) // expired challenge
    const good = code(setup.secret, 1)
    const s2 = await post('/auth/mfa/verify', { mfaToken: step1.body.mfaToken, code: good })
    expect(s2.status).toBe(200); expect(s2.cookie).toMatch(/=/); expect(s2.body.user.id).toBe(u.id)
    // replay of the same code (same time step) is refused
    expect((await post('/auth/mfa/verify', { mfaToken: (await login(addr)).body.mfaToken, code: good })).status).toBe(401)
    // an issued session works
    expect((await fetch(`${w.base}/auth/session`, { headers: { cookie: s2.cookie, origin: ORIGIN } })).status).toBe(200)

    // recovery code: works exactly once
    const rc = en.recoveryCodes[0]
    expect((await post('/auth/mfa/verify', { mfaToken: (await login(addr)).body.mfaToken, recoveryCode: rc })).status).toBe(200)
    expect((await post('/auth/mfa/verify', { mfaToken: (await login(addr)).body.mfaToken, recoveryCode: rc })).status).toBe(401)
    expect((await u.json('/auth/mfa/status')).body.recoveryCodesLeft).toBe(9)

    // password reset does not bypass MFA
    await post('/auth/password/forgot', { email: addr }); const t = tokenFrom(addr, 'Reset')
    expect((await post('/auth/password/reset', { token: t, newPassword: 'brand-new-horse-battery-42' })).status).toBe(200)
    expect((await login(addr, 'brand-new-horse-battery-42')).body.mfaRequired).toBe(true)
    expect((await w.prisma.auditLog.count({ where: { userId: u.id, eventType: { in: ['MFA_ENABLED', 'AUTH_MFA_FAILED', 'MFA_RECOVERY_CODE_USED', 'AUTH_MFA_CHALLENGE'] } } }))).toBeGreaterThanOrEqual(4)
  })

  it('brute force of the second factor locks the account; disable needs password AND a valid code', async () => {
    const u = await w.user('nina'); const addr = 'nina@example.test'
    const setup = (await u.json('/auth/mfa/setup', { method: 'POST', body: JSON.stringify({ password: PASSWORD }) })).body
    await u.json('/auth/mfa/enable', { method: 'POST', body: JSON.stringify({ code: code(setup.secret) }) })
    expect((await u.json('/auth/mfa/disable', { method: 'POST', body: JSON.stringify({ password: PASSWORD, code: '111111' }) })).status).toBe(401)
    expect((await u.json('/auth/mfa/disable', { method: 'POST', body: JSON.stringify({ password: 'nope-nope-nope-1', code: code(setup.secret, 1) }) })).status).toBe(401)
    const ch = (await login(addr)).body.mfaToken
    const statuses: number[] = []
    for (let i = 0; i < 12; i++) statuses.push((await post('/auth/mfa/verify', { mfaToken: ch, code: String(100000 + i) })).status)
    expect(statuses.every((s) => s === 401 || s === 429)).toBe(true)
    expect((await w.prisma.user.findUnique({ where: { id: u.id } }))!.lockedUntil).not.toBeNull()
    expect((await post('/auth/mfa/verify', { mfaToken: ch, code: code(setup.secret, 1) })).status).toBeGreaterThanOrEqual(401) // even the right code is refused while locked
    await w.prisma.user.update({ where: { id: u.id }, data: { lockedUntil: null, failedLogins: 0 } })
    expect((await u.json('/auth/mfa/disable', { method: 'POST', body: JSON.stringify({ password: PASSWORD, code: code(setup.secret, 1) }) })).status).toBe(200)
    expect((await login(addr)).body.mfaRequired).toBeUndefined() // plain login again
    expect(await w.prisma.mfaRecoveryCode.count({ where: { userId: u.id } })).toBe(0)
  })
})
