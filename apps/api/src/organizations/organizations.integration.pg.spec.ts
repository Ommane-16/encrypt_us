/** Organizations on the real stack: tenant isolation, invitations, roles, conversations, classification policy, offboarding. */
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { randomBytes } from 'node:crypto'
import { bootWorld, RP, type World, type TestUser } from '../../test/http-world'

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eu-org-it-'))
let w: World
let alice: TestUser, bob: TestUser, carol: TestUser, dave: TestUser, erin: TestUser, frank: TestUser, eve: TestUser
let orgA: string, orgB: string
const J = (v: unknown): RequestInit => ({ body: JSON.stringify(v) })
const P = (v: unknown): RequestInit => ({ method: 'POST', body: JSON.stringify(v) })
const verify = (...us: TestUser[]) => w.prisma.user.updateMany({ where: { id: { in: us.map((u) => u.id) } }, data: { isVerified: true } })
const email = (u: TestUser) => `${u.name}@example.test`
const POLICY = (o: any = {}) => ({ securityPreset: 'STANDARD', maxViews: null, maxViewingDurationSecs: 300, downloadDisabled: true, forwardDisabled: false, watermarkRequired: false, screenshotWarning: false, auditAccess: true, expirationMode: 'AFTER_SEND', expirationDate: new Date(Date.now() + 3600_000).toISOString(), ...o })
async function join(org: string, owner: TestUser, u: TestUser, role: string) {
  const inv = (await owner.json(`/organizations/${org}/invitations`, P({ email: email(u), role }))).body
  const r = await u.json(`/organizations/invitations/${inv.id}/accept`, { method: 'POST' })
  if (r.status !== 200) throw new Error(`join failed ${r.status} ${JSON.stringify(r.body)}`)
}

beforeAll(async () => {
  process.env.TRANSFER_STORAGE_PATH = path.join(tmp, 'store')
  w = await bootWorld()
  ;[alice, bob, carol, dave, erin, frank, eve] = await Promise.all(['alice', 'bob', 'carol', 'dave', 'erin', 'frank', 'eve'].map((n) => w.user(n)))
  await verify(alice, bob, carol, dave, erin, frank, eve)
  orgA = (await alice.json('/organizations', P({ name: 'Acme Corp' }))).body.id
  orgB = (await bob.json('/organizations', P({ name: 'Beta Ltd' }))).body.id
}, 120_000)
afterAll(async () => { await w?.close(); fs.rmSync(tmp, { recursive: true, force: true }) })

describe('create / profile / settings', () => {
  it('creates an org with the caller as OWNER; validates; slug unique; settings admin-only and validated', async () => {
    const o = (await alice.json(`/organizations/${orgA}`)).body
    expect(o).toMatchObject({ name: 'Acme Corp', slug: 'acme-corp', role: 'OWNER', memberCount: 1 })
    expect(o.settings).toMatchObject({ defaultClassification: 'INTERNAL', allowExternalSharing: true })
    expect((await alice.json('/organizations', P({ name: 'x' }))).status).toBe(400)
    expect((await alice.json('/organizations', P({ name: 'Another', slug: 'acme-corp' }))).status).toBe(409)
    expect((await alice.json('/organizations', P({ name: 'Bad', slug: 'Bad Slug!' }))).status).toBe(400)
    expect((await alice.json(`/organizations/${orgA}`, { method: 'PATCH', ...J({ description: 'We build things', settings: { maxLinkExpiryHours: 48 } }) })).status).toBe(200)
    expect((await alice.json(`/organizations/${orgA}`, { method: 'PATCH', ...J({ settings: { defaultClassification: 'TOP' } }) })).status).toBe(400)
    expect((await alice.json(`/organizations/${orgA}`, { method: 'PATCH', ...J({ settings: { maxLinkExpiryHours: 0 } }) })).status).toBe(400)
    expect((await alice.json('/organizations')).body.map((x: any) => x.id)).toEqual([orgA])
  })
})

describe('tenant isolation: another organization\'s data cannot be reached by changing an id', () => {
  it('every org route answers 404 to a non-member (indistinguishable from "does not exist"); org-scoped resources are never reachable through another org\'s URL', async () => {
    const conv = (await alice.json(`/organizations/${orgA}/conversations`, P({ name: 'secret-plans', memberIds: [] }))).body.id
    const inv = (await alice.json(`/organizations/${orgA}/invitations`, P({ email: 'someone@example.test', role: 'MEMBER' }))).body.id
    const routes: Array<[string, string, any?]> = [
      ['GET', `/organizations/${orgA}`], ['PATCH', `/organizations/${orgA}`, { name: 'pwned' }], ['GET', `/organizations/${orgA}/members`],
      ['PATCH', `/organizations/${orgA}/members/${alice.id}`, { role: 'MEMBER' }], ['DELETE', `/organizations/${orgA}/members/${alice.id}`],
      ['POST', `/organizations/${orgA}/invitations`, { email: 'x@example.test' }], ['GET', `/organizations/${orgA}/invitations`], ['DELETE', `/organizations/${orgA}/invitations/${inv}`],
      ['POST', `/organizations/${orgA}/conversations`, { name: 'x', memberIds: [] }], ['GET', `/organizations/${orgA}/conversations`],
      ['POST', `/organizations/${orgA}/conversations/${conv}/members`, { userId: bob.id }], ['GET', `/organizations/${orgA}/activity`],
    ]
    expect((await bob.json(`/organizations/00000000-0000-4000-8000-000000000000`)).status).toBe(404) // a truly missing org gives the same status
    for (const [m, p, b] of routes) {
      const r = await bob.json(p, { method: m, ...(b ? J(b) : {}) })
      expect(r.status, `${m} ${p}`).toBe(404)
      expect(JSON.stringify(r.body), `${m} ${p} must not leak`).not.toMatch(/Acme|secret-plans/) // nothing about the real resource is revealed
    }
    expect((await bob.json('/organizations/not-a-uuid')).status).toBe(404)
    // Bob is a legitimate member of org B. Using B's URL with A's conversation id must not leak or modify A's conversation.
    expect((await bob.json(`/organizations/${orgB}/conversations/${conv}/members`, P({ userId: bob.id }))).status).toBe(404)
    expect((await w.prisma.conversationMember.count({ where: { conversationId: conv, userId: bob.id } }))).toBe(0)
    expect((await bob.json(`/organizations/${orgB}/invitations/${inv}`, { method: 'DELETE' })).status).toBe(404)
    expect((await w.prisma.organizationInvitation.findUnique({ where: { id: inv } }))!.status).toBe('PENDING')
    // Org A's activity feed never contains org B events and vice versa.
    const a = (await alice.json(`/organizations/${orgA}/activity`)).body, b = (await bob.json(`/organizations/${orgB}/activity`)).body
    expect(JSON.stringify(a)).not.toContain(orgB); expect(JSON.stringify(b)).not.toContain(orgA)
    // Org conversations cannot be created over members of another tenant.
    expect((await alice.json(`/organizations/${orgA}/conversations`, P({ name: 'leak', memberIds: [bob.id] }))).status).toBe(400)
    // The generic conversation endpoint cannot fabricate an organization conversation.
    expect((await alice.json('/conversations', P({ type: 'ORGANIZATION', name: 'x', memberIds: [bob.id] }))).status).toBe(400)
  })
})

describe('invitations', () => {
  it('only a verified recipient can accept; strangers get 404; duplicates, expiry, rejection, revocation behave', async () => {
    const unv = await w.user('unverified'); const i1 = (await alice.json(`/organizations/${orgA}/invitations`, P({ email: email(unv), role: 'MEMBER' }))).body
    expect((await unv.json('/organizations/invitations/mine')).body).toEqual([]) // unverified: nothing is offered
    const r0 = await unv.json(`/organizations/invitations/${i1.id}/accept`, { method: 'POST' }); expect(r0.status).toBe(403); expect(r0.body.code).toBe('EMAIL_NOT_VERIFIED')
    expect((await alice.json(`/organizations/${orgA}/invitations`, P({ email: email(unv).toUpperCase(), role: 'MEMBER' }))).status).toBe(409) // duplicate pending (case-insensitive)
    await verify(unv)
    expect((await dave.json(`/organizations/invitations/${i1.id}/accept`, { method: 'POST' })).status).toBe(404) // someone else's invitation
    expect((await unv.json('/organizations/invitations/mine')).body[0]).toMatchObject({ id: i1.id, organizationName: 'Acme Corp', role: 'MEMBER' })
    expect((await unv.json(`/organizations/invitations/${i1.id}/accept`, { method: 'POST' })).status).toBe(200)
    expect((await unv.json(`/organizations/invitations/${i1.id}/accept`, { method: 'POST' })).status).toBe(409)
    expect((await alice.json(`/organizations/${orgA}/invitations`, P({ email: email(unv) }))).status).toBe(409) // already a member
    // reject / revoke / expire
    const i2 = (await alice.json(`/organizations/${orgA}/invitations`, P({ email: email(dave), role: 'MEMBER' }))).body
    expect((await dave.json(`/organizations/invitations/${i2.id}/reject`, { method: 'POST' })).body.status).toBe('REJECTED')
    expect(await w.prisma.organizationMember.count({ where: { organizationId: orgA, userId: dave.id } })).toBe(0)
    const i3 = (await alice.json(`/organizations/${orgA}/invitations`, P({ email: email(dave), role: 'MEMBER' }))).body
    expect((await alice.json(`/organizations/${orgA}/invitations/${i3.id}`, { method: 'DELETE' })).status).toBe(200)
    expect((await dave.json(`/organizations/invitations/${i3.id}/accept`, { method: 'POST' })).status).toBe(409)
    const i4 = (await alice.json(`/organizations/${orgA}/invitations`, P({ email: email(dave), role: 'MEMBER' }))).body
    await w.prisma.organizationInvitation.update({ where: { id: i4.id }, data: { expiresAt: new Date(Date.now() - 1000) } })
    expect((await dave.json(`/organizations/invitations/${i4.id}/accept`, { method: 'POST' })).status).toBe(409)
    expect((await dave.json('/organizations/invitations/mine')).body).toEqual([])
    // concurrent accepts: exactly one membership
    const i5 = (await alice.json(`/organizations/${orgA}/invitations`, P({ email: email(dave), role: 'MEMBER' }))).body
    const rs = await Promise.all(Array.from({ length: 6 }, () => dave.json(`/organizations/invitations/${i5.id}/accept`, { method: 'POST' })))
    expect(rs.filter((r) => r.status === 200).length).toBe(1)
    expect(await w.prisma.organizationMember.count({ where: { organizationId: orgA, userId: dave.id } })).toBe(1)
    await alice.json(`/organizations/${orgA}/members/${dave.id}`, { method: 'DELETE' }); await alice.json(`/organizations/${orgA}/members/${unv.id}`, { method: 'DELETE' })
  })
})

describe('roles and permissions (server-enforced)', () => {
  it('grant limits per role, no self-promotion, owner protections, ownership transfer', async () => {
    await join(orgA, alice, carol, 'ADMIN'); await join(orgA, alice, dave, 'MANAGER'); await join(orgA, alice, erin, 'MEMBER'); await join(orgA, alice, frank, 'EXTERNAL')
    // inviting: manager cannot invite ADMIN/MANAGER; member cannot invite at all; nobody but an owner can invite OWNER (never via invitation)
    expect((await dave.json(`/organizations/${orgA}/invitations`, P({ email: 'n1@example.test', role: 'ADMIN' }))).status).toBe(403)
    expect((await dave.json(`/organizations/${orgA}/invitations`, P({ email: 'n2@example.test', role: 'MEMBER' }))).status).toBe(201)
    expect((await erin.json(`/organizations/${orgA}/invitations`, P({ email: 'n3@example.test', role: 'MEMBER' }))).status).toBe(403)
    expect((await frank.json(`/organizations/${orgA}/invitations`, P({ email: 'n4@example.test' }))).status).toBe(403)
    expect((await alice.json(`/organizations/${orgA}/invitations`, P({ email: 'n5@example.test', role: 'OWNER' }))).status).toBe(403)
    // role changes
    expect((await carol.json(`/organizations/${orgA}/members/${erin.id}`, { method: 'PATCH', ...J({ role: 'ADMIN' }) })).status).toBe(403) // admin cannot mint admins
    expect((await carol.json(`/organizations/${orgA}/members/${erin.id}`, { method: 'PATCH', ...J({ role: 'MANAGER' }) })).status).toBe(200)
    expect((await carol.json(`/organizations/${orgA}/members/${alice.id}`, { method: 'PATCH', ...J({ role: 'MEMBER' }) })).status).toBe(403) // cannot touch the owner
    expect((await carol.json(`/organizations/${orgA}/members/${carol.id}`, { method: 'PATCH', ...J({ role: 'OWNER' }) })).status).toBe(403) // no self-promotion
    expect((await dave.json(`/organizations/${orgA}/members/${carol.id}`, { method: 'PATCH', ...J({ role: 'MEMBER' }) })).status).toBe(403) // manager cannot demote an admin
    expect((await erin.json(`/organizations/${orgA}/members/${frank.id}`, { method: 'PATCH', ...J({ role: 'MEMBER' }) })).status).toBe(200) // manager may grant MEMBER
    expect((await erin.json(`/organizations/${orgA}/members/${frank.id}`, { method: 'PATCH', ...J({ role: 'EXTERNAL' }) })).status).toBe(200)
    expect((await alice.json(`/organizations/${orgA}/members/${frank.id}`, { method: 'PATCH', ...J({ role: 'SUPERUSER' }) })).status).toBe(400)
    // settings: admin+ only
    expect((await dave.json(`/organizations/${orgA}`, { method: 'PATCH', ...J({ name: 'Hacked' }) })).status).toBe(403)
    expect((await carol.json(`/organizations/${orgA}`, { method: 'PATCH', ...J({ description: 'by admin' }) })).status).toBe(200)
    // externals cannot list members
    expect((await frank.json(`/organizations/${orgA}/members`)).status).toBe(403)
    expect((await erin.json(`/organizations/${orgA}/members`)).body.length).toBe(5)
    // owner protection + transfer
    expect((await alice.json(`/organizations/${orgA}/members/${alice.id}`, { method: 'PATCH', ...J({ role: 'ADMIN' }) })).status).toBe(409)
    expect((await alice.json(`/organizations/${orgA}/members/${alice.id}`, { method: 'DELETE' })).status).toBe(409)
    expect((await alice.json(`/organizations/${orgA}/members/${carol.id}`, { method: 'PATCH', ...J({ role: 'OWNER' }) })).status).toBe(200)
    expect((await alice.json(`/organizations/${orgA}/members/${alice.id}`, { method: 'PATCH', ...J({ role: 'ADMIN' }) })).status).toBe(200)
    expect((await carol.json(`/organizations/${orgA}/members/${alice.id}`, { method: 'PATCH', ...J({ role: 'OWNER' }) })).status).toBe(200) // restore
    expect((await carol.json(`/organizations/${orgA}/members/${carol.id}`, { method: 'PATCH', ...J({ role: 'ADMIN' }) })).status).toBe(200) // an owner may step down while another owner exists
    expect((await carol.json(`/organizations/${orgA}`)).body.role).toBe('ADMIN')
  })

  it('activity history: manager+ only, records the above, scoped to the organization', async () => {
    expect((await erin.json(`/organizations/${orgA}/activity`)).status).toBe(200) // erin is a manager now
    expect((await frank.json(`/organizations/${orgA}/activity`)).status).toBe(403)
    const ev = (await alice.json(`/organizations/${orgA}/activity?limit=200`)).body
    const types = new Set(ev.map((e: any) => e.eventType))
    for (const t of ['ORG_CREATED', 'ORG_INVITATION_SENT', 'ORG_INVITATION_ACCEPTED', 'ORG_ROLE_CHANGED', 'ORG_SETTINGS_CHANGED', 'ORG_INVITATION_REJECTED', 'ORG_INVITATION_REVOKED', 'ORG_MEMBER_REMOVED']) expect(types.has(t), t).toBe(true)
    expect(ev[0].seq).toBeGreaterThan(ev[ev.length - 1].seq)
  })
})

describe('organization conversations, classification policy and offboarding (E2EE files through the real transfer path)', () => {
  let conv: string
  const send = (u: TestUser, c: string, o: { classification?: string; policy?: any; name?: string } = {}) =>
    u.client.secureSend({ userId: u.id, conversationId: c, file: { name: o.name ?? 'doc.bin', type: 'application/octet-stream', blob: new Blob([randomBytes(20_000)]) }, policy: POLICY(o.policy), classification: o.classification })
  const code = async (p: Promise<any>) => { try { await p; return 'OK' } catch (e: any) { return e?.detail ?? e?.code ?? e?.message } }

  beforeAll(async () => {
    for (const u of [alice, carol, erin, frank]) { const r = await u.client.ensureIdentity(u.id); if (r.status !== 'READY') await u.client.createIdentity(u.id, RP) }
    conv = (await alice.json(`/organizations/${orgA}/conversations`, P({ name: 'projects', memberIds: [carol.id, erin.id, frank.id] }))).body.id
  })

  it('conversation rules: externals cannot start conversations; non-participants cannot add members; allowExternalSharing=false is enforced', async () => {
    expect((await frank.json(`/organizations/${orgA}/conversations`, P({ name: 'x', memberIds: [] }))).status).toBe(403)
    expect((await alice.json(`/organizations/${orgA}/conversations`, P({ name: '', memberIds: [] }))).status).toBe(400)
    const mine = (await frank.json(`/organizations/${orgA}/conversations`)).body; expect(mine.map((c: any) => c.id)).toEqual([conv])
    const only = (await alice.json(`/organizations/${orgA}/conversations`, P({ name: 'alice-only', memberIds: [] }))).body.id
    expect((await erin.json(`/organizations/${orgA}/conversations/${only}/members`, P({ userId: erin.id }))).status).toBe(404) // not a participant: invisible
    expect((await alice.json(`/organizations/${orgA}/conversations/${only}/members`, P({ userId: carol.id }))).status).toBe(201)
    expect((await alice.json(`/organizations/${orgA}/conversations/${only}/members`, P({ userId: carol.id }))).status).toBe(409)
    expect((await alice.json(`/organizations/${orgA}/conversations/${only}/members`, P({ userId: bob.id }))).status).toBe(400) // other tenant
    await alice.json(`/organizations/${orgA}`, { method: 'PATCH', ...J({ settings: { allowExternalSharing: false } }) })
    expect((await alice.json(`/organizations/${orgA}/conversations/${only}/members`, P({ userId: frank.id }))).status).toBe(409)
    expect((await alice.json(`/organizations/${orgA}/conversations`, P({ name: 'ext', memberIds: [frank.id] }))).status).toBe(409)
    expect((await alice.json(`/organizations/${orgA}/invitations`, P({ email: 'ext@example.test', role: 'EXTERNAL' }))).status).toBe(409)
    await alice.json(`/organizations/${orgA}`, { method: 'PATCH', ...J({ settings: { allowExternalSharing: true } }) })
  })

  it('classification rules are enforced on upload', async () => {
    expect(await code(send(alice, conv))).toBe('OK') // INTERNAL default, external recipient allowed
    expect(await code(send(alice, conv, { classification: 'CONFIDENTIAL' }))).toBe('OK')
    await expect(send(alice, conv, { classification: 'HIGHLY_CONFIDENTIAL' })).rejects.toBeTruthy() // external recipient (frank) present
    // a conversation without externals
    const inner = (await alice.json(`/organizations/${orgA}/conversations`, P({ name: 'inner', memberIds: [carol.id, erin.id] }))).body.id
    await expect(send(alice, inner, { classification: 'HIGHLY_CONFIDENTIAL', policy: { downloadDisabled: false } })).rejects.toBeTruthy() // downloads must be off
    await expect(send(alice, inner, { classification: 'RESTRICTED', policy: { maxViewingDurationSecs: 3600 } })).rejects.toBeTruthy() // window too long
    await expect(send(alice, inner, { classification: 'RESTRICTED', policy: { maxViewingDurationSecs: null } })).rejects.toBeTruthy()
    expect(await code(send(alice, inner, { classification: 'HIGHLY_CONFIDENTIAL', policy: { maxViewingDurationSecs: 600 } }))).toBe('OK')
    // classification below the organization default, or an invalid one, is refused; classification outside organizations is refused
    await w.prisma.organization.update({ where: { id: orgA }, data: { defaultClassification: 'CONFIDENTIAL' } })
    await expect(send(alice, inner, { classification: 'PUBLIC' })).rejects.toBeTruthy()
    await expect(send(alice, inner, { classification: 'NOPE' })).rejects.toBeTruthy()
    await w.prisma.organization.update({ where: { id: orgA }, data: { defaultClassification: 'INTERNAL' } })
    const rows = await w.prisma.media.findMany({ where: { ownerId: alice.id }, select: { classification: true } })
    expect(new Set(rows.map((r: any) => r.classification))).toEqual(new Set(['INTERNAL', 'CONFIDENTIAL', 'HIGHLY_CONFIDENTIAL']))
    const plain = (await alice.json('/conversations', P({ type: 'DIRECT', memberIds: [carol.id] }))).body.id
    await expect(send(alice, plain, { classification: 'INTERNAL' })).rejects.toBeTruthy()
  })

  it('classification rules are enforced on secure links', async () => {
    const mk = async (cls: string, pol: any = {}) => { const m: any = await send(alice, (await alice.json(`/organizations/${orgA}/conversations`, P({ name: `l-${cls}-${Math.random()}`, memberIds: [carol.id] }))).body.id, { classification: cls, policy: pol }); return m.mediaId as string }
    const link = async (mediaId: string, body: any) => { const { linkEnvelope } = await alice.client.createLinkEnvelope({ userId: alice.id, mediaId }); return alice.json(`/media/${mediaId}/link`, P({ ...body, linkEnvelope })) }
    await w.prisma.organization.update({ where: { id: orgA }, data: { defaultClassification: 'PUBLIC' } }) // PUBLIC media needs a PUBLIC floor
    const pub = await mk('PUBLIC', { downloadDisabled: false }), conf = await mk('CONFIDENTIAL'), hc = await mk('HIGHLY_CONFIDENTIAL'), rs = await mk('RESTRICTED')
    expect((await link(pub, { expirationMinutes: 60 * 40 })).status).toBeLessThan(300)
    expect((await link(conf, { expirationMinutes: 60 })).status).toBe(403) // passphrase required
    expect((await link(conf, { expirationMinutes: 60 * 30, passphrase: 'correct horse' })).status).toBe(403) // > 24 h
    expect((await link(conf, { expirationMinutes: 60 * 12, passphrase: 'correct horse' })).status).toBeLessThan(300)
    expect((await link(hc, { expirationMinutes: 120, passphrase: 'correct horse' })).status).toBe(403) // views must be capped
    expect((await link(hc, { expirationMinutes: 120, passphrase: 'correct horse', maxViews: 10 })).status).toBe(403)
    expect((await link(hc, { expirationMinutes: 300, passphrase: 'correct horse', maxViews: 3 })).status).toBe(403) // > 4 h
    expect((await link(hc, { expirationMinutes: 120, passphrase: 'correct horse', maxViews: 3 })).status).toBeLessThan(300)
    const r = await link(rs, { expirationMinutes: 5, passphrase: 'correct horse', maxViews: 1 }); expect(r.status).toBe(403); expect(JSON.stringify(r.body)).toContain('cannot be shared by link')
    // organization-level caps apply on top
    await alice.json(`/organizations/${orgA}`, { method: 'PATCH', ...J({ settings: { maxLinkExpiryHours: 2, requirePassphraseForLinks: true } }) })
    expect((await link(pub, { expirationMinutes: 180 })).status).toBe(403)
    expect((await link(pub, { expirationMinutes: 60 })).status).toBe(403) // passphrase now mandatory
    expect((await link(pub, { expirationMinutes: 60, passphrase: 'correct horse' })).status).toBeLessThan(300)
    await alice.json(`/organizations/${orgA}`, { method: 'PATCH', ...J({ settings: { allowExternalSharing: false } }) })
    expect((await link(pub, { expirationMinutes: 60, passphrase: 'correct horse' })).status).toBe(403)
    await alice.json(`/organizations/${orgA}`, { method: 'PATCH', ...J({ settings: { allowExternalSharing: true, maxLinkExpiryHours: null, requirePassphraseForLinks: false, defaultClassification: 'INTERNAL' } }) })
  })

  it('offboarding: a removed member leaves org conversations and immediately loses access to media shared there', async () => {
    const msg: any = await send(alice, conv)
    const opened: any = await erin.api.openMedia(msg.mediaId)
    const get = () => erin.fetch(`/media/${msg.mediaId}/ciphertext?session=${opened.sessionId}`, { headers: { range: 'bytes=0-9' } })
    expect((await get()).status).toBe(206)
    expect((await frank.json(`/organizations/${orgA}/members/${erin.id}`, { method: 'DELETE' })).status).toBe(403) // an external cannot remove anyone
    expect((await alice.json(`/organizations/${orgA}/members/${erin.id}`, { method: 'DELETE' })).status).toBe(200)
    expect((await get()).status).toBe(403)                                   // existing viewing session is dead immediately
    expect((await erin.json(`/media/${msg.mediaId}/envelope`)).status).toBeGreaterThanOrEqual(403)
    expect(await w.prisma.conversationMember.count({ where: { conversationId: conv, userId: erin.id } })).toBe(0)
    expect((await erin.json(`/organizations/${orgA}`)).status).toBe(404)
    expect((await erin.json('/organizations')).body).toEqual([])
    const ev = (await alice.json(`/organizations/${orgA}/activity`)).body.find((e: any) => e.eventType === 'ORG_MEMBER_REMOVED' && e.detail.includes(erin.id))
    expect(ev.detail).toMatch(/revokedMedia=[1-9]/)
    // leaving: a member may leave on their own
    expect((await frank.json(`/organizations/${orgA}/members/${frank.id}`, { method: 'DELETE' })).status).toBe(200)
  })
})
