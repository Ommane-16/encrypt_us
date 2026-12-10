/** WebSocket on the real stack: handshake security, per-delivery authorization, revocation, presence, sync, multi-instance (Redis). */
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import WebSocket from 'ws'
import { bootWorld, directConversation, RP, ORIGIN, type World, type TestUser } from '../../test/http-world'
import { RealtimeService } from './realtime.service'

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eu-rt-it-'))
let w: World, w2: World, alice: TestUser, bob: TestUser, carol: TestUser, eve: TestUser, ab: string
const J = (v: unknown): RequestInit => ({ method: 'POST', body: JSON.stringify(v) })
const send = (u: TestUser, conv: string, text: string) => u.client.sendSecureText({ userId: u.id, conversationId: conv, text })
const wsUrl = (world: World) => world.base.replace('http', 'ws') + '/../ws'.replace('/../', '/').replace('/ws', '') + '/ws'
const urlOf = (world: World) => world.base.replace(/^http/, 'ws').replace(/\/api$/, '/api/ws')

interface Sock { ws: WebSocket; events: any[]; closed: Promise<number>; next(pred: (e: any) => boolean, ms?: number): Promise<any>; none(pred: (e: any) => boolean, ms?: number): Promise<boolean> }
function connect(world: World, u: TestUser, o: { origin?: string | null; cookie?: string | null } = {}): Promise<Sock> {
  return new Promise((resolve, reject) => {
    const headers: Record<string, string> = {}
    const origin = o.origin === undefined ? ORIGIN : o.origin; if (origin) headers.origin = origin
    const cookie = o.cookie === undefined ? u.cookie : o.cookie; if (cookie) headers.cookie = cookie
    const ws = new WebSocket(urlOf(world), { headers }); const events: any[] = []; const waiters: Array<() => void> = []
    const closed = new Promise<number>((r) => ws.on('close', (c) => r(c)))
    ws.on('message', (d) => { events.push(JSON.parse(d.toString())); waiters.splice(0).forEach((f) => f()) })
    const sock: Sock = {
      ws, events, closed,
      next: (pred, ms = 3000) => new Promise((res, rej) => { const t0 = Date.now(); const check = () => { const e = events.find(pred); if (e) return res(e); if (Date.now() - t0 > ms) return rej(new Error(`timeout waiting; got ${JSON.stringify(events)}`)); waiters.push(check); setTimeout(check, 50) }; check() }),
      none: async (pred, ms = 600) => { await new Promise((r) => setTimeout(r, ms)); return !events.some(pred) },
    }
    ws.on('open', () => sock.next((e) => e.t === 'hello').then(() => resolve(sock), reject))
    ws.on('unexpected-response', (_req, res) => reject(Object.assign(new Error(`HTTP ${res.statusCode}`), { status: res.statusCode })))
    ws.on('error', () => undefined)
  })
}
/** Close sockets and wait until the server has processed the disconnects (presence settles), so tests do not bleed into each other. */
const closeAll = async (...socks: Sock[]) => { socks.forEach((x) => x.ws.close()); await Promise.all(socks.map((x) => x.closed)); await new Promise((r) => setTimeout(r, 350)) }
const status = async (p: Promise<any>) => { try { await p; return 200 } catch (e: any) { return e.status ?? e.message } }

beforeAll(async () => {
  process.env.TRANSFER_STORAGE_PATH = path.join(tmp, 'store')
  process.env.REDIS_URL = 'redis://127.0.0.1:6379'
  w = await bootWorld()
  ;[alice, bob, carol, eve] = await Promise.all(['alice', 'bob', 'carol', 'eve'].map((n) => w.user(n)))
  for (const u of [alice, bob, carol, eve]) await u.client.createIdentity(u.id, RP)
  ab = await directConversation(alice, bob)
}, 120_000)
afterAll(async () => { await w2?.app.close(); await w?.close(); fs.rmSync(tmp, { recursive: true, force: true }) })

describe('handshake', () => {
  it('requires an allowed Origin and a live session cookie; rejects everything else before upgrading', async () => {
    expect(await status(connect(w, alice, { cookie: null }))).toBe(401)
    expect(await status(connect(w, alice, { cookie: 'eu_session=garbage' }))).toBe(401)
    expect(await status(connect(w, alice, { origin: 'https://evil.example' }))).toBe(403) // cross-site WebSocket hijacking
    expect(await status(connect(w, alice, { origin: null }))).toBe(403)
    const bearerOnly = await status(new Promise((_, rej) => { const ws = new WebSocket(urlOf(w), { headers: { origin: ORIGIN, authorization: `Bearer ${alice.cookie.split('=')[1]}` } }); ws.on('unexpected-response', (_r, res) => rej({ status: res.statusCode })); ws.on('open', () => rej({ status: 200 })); ws.on('error', () => undefined) }))
    expect(bearerOnly).toBe(401) // tokens in headers are not accepted for browser sockets
    const ok = await connect(w, alice); expect(ok.events[0]).toMatchObject({ t: 'hello', userId: alice.id }); await closeAll(ok)
  })
})

describe('delivery and authorization', () => {
  it('members get metadata-only events; outsiders get nothing; leaving a conversation stops events immediately', async () => {
    const [sb, se, sa] = await Promise.all([connect(w, bob), connect(w, eve), connect(w, alice)])
    const m = await send(alice, ab, 'secret')
    const ev = await sb.next((e) => e.t === 'message.new')
    expect(ev).toMatchObject({ conversationId: ab, messageId: m.id, senderId: alice.id })
    expect(JSON.stringify(ev)).not.toMatch(/secret|ciphertext/); expect(Object.keys(ev).sort()).toEqual(['conversationId', 'createdAt', 'messageId', 'senderId', 't'])
    expect(await sa.next((e) => e.t === 'message.new' && e.messageId === m.id)).toBeTruthy() // the sender's other tabs/devices
    expect(await se.none((e) => e.t === 'message.new')).toBe(true) // Eve is not a member
    // removal from the conversation stops delivery at once (membership is checked at delivery time)
    await w.prisma.conversationMember.deleteMany({ where: { conversationId: ab, userId: bob.id } })
    const m2 = await send(alice, ab, 'after bob left').catch(() => null); void m2
    expect(await sb.none((e) => e.t === 'message.new' && e.messageId !== m.id)).toBe(true)
    await w.prisma.conversationMember.create({ data: { conversationId: ab, userId: bob.id, role: 'MEMBER' } })
    await closeAll(sb, se, sa)
  })

  it('read receipts reach the peers of the conversation; deletions are announced; frames are validated and rate-limited', async () => {
    const [sa, sb, sc] = await Promise.all([connect(w, alice), connect(w, bob), connect(w, carol)])
    sb.ws.send(JSON.stringify({ t: 'read', conversationId: ab }))
    expect(await sa.next((e) => e.t === 'read' && e.userId === bob.id && e.conversationId === ab)).toBeTruthy()
    expect(await sc.none((e) => e.t === 'read')).toBe(true) // Carol shares no conversation with them
    sc.ws.send(JSON.stringify({ t: 'read', conversationId: ab })) // a non-member cannot mark/announce reads
    expect(await sa.none((e) => e.t === 'read' && e.userId === carol.id)).toBe(true)
    const m = await send(alice, ab, 'to delete'); await sb.next((e) => e.t === 'message.new' && e.messageId === m.id)
    await alice.fetch(`/conversations/${ab}/messages/${m.id}`, { method: 'DELETE' })
    expect(await sb.next((e) => e.t === 'message.deleted' && e.messageId === m.id)).toBeTruthy()
    sa.ws.send(JSON.stringify({ t: 'ping' })); expect(await sa.next((e) => e.t === 'pong')).toBeTruthy()
    const bad = await connect(w, carol); bad.ws.send('not json'); expect(await bad.closed).toBe(4400)
    const unk = await connect(w, carol); unk.ws.send(JSON.stringify({ t: 'subscribe', conversationId: ab })); expect(await unk.closed).toBe(4400) // there is no client-driven subscription
    const flood = await connect(w, carol); for (let i = 0; i < 40; i++) flood.ws.send(JSON.stringify({ t: 'ping' })); expect(await flood.closed).toBe(4429)
    await closeAll(sa, sb, sc)
  })
})

describe('presence', () => {
  it('online/offline transitions go only to people sharing a conversation, once per user (not per tab)', async () => {
    const sa = await connect(w, alice)
    const sb1 = await connect(w, bob); await sa.next((e) => e.t === 'presence' && e.userId === bob.id && e.online)
    const before = sa.events.filter((e) => e.t === 'presence' && e.userId === bob.id).length
    const sb2 = await connect(w, bob) // second tab: no new transition
    await new Promise((r) => setTimeout(r, 500))
    expect(sa.events.filter((e) => e.t === 'presence' && e.userId === bob.id).length).toBe(before) // second tab: no new transition
    sb1.ws.close(); await sb1.closed; await new Promise((r) => setTimeout(r, 300))
    expect(sa.events.some((e) => e.t === 'presence' && e.userId === bob.id && !e.online)).toBe(false) // still online via the second tab
    sb2.ws.close(); await sa.next((e) => e.t === 'presence' && e.userId === bob.id && e.online === false)
    expect((await w.prisma.user.findUnique({ where: { id: bob.id } }))!.isOnline).toBe(false)
    const se = await connect(w, eve); expect(await se.none((e) => e.t === 'presence' && e.userId === bob.id)).toBe(true)
    await closeAll(sa, se)
  })
})

describe('session lifecycle', () => {
  it('revoked sessions and deactivated accounts are disconnected (4401)', async () => {
    const u = await w.user('shortlived'); await u.client.createIdentity(u.id, RP)
    const s1 = await connect(w, u); const rt = w.app.get(RealtimeService)
    expect((await u.json('/auth/logout-all', { method: 'POST' })).status).toBeLessThan(300)
    await rt.revalidateNow(); expect(await s1.closed).toBe(4401)
    const v = await w.user('deactivated'); const s2 = await connect(w, v)
    await w.prisma.user.update({ where: { id: v.id }, data: { isActive: false } })
    await rt.revalidateNow(); expect(await s2.closed).toBe(4401)
  })
})

describe('reconnect and synchronization', () => {
  it('after a dropped connection the client resyncs everything it missed with `after`, in order, without duplicates', async () => {
    const c = await directConversation(carol, alice)
    const sa = await connect(w, alice); const first = await send(carol, c, 'one'); await sa.next((e) => e.t === 'message.new' && e.messageId === first.id)
    const lastSeen = first.id; sa.ws.terminate(); await new Promise((r) => setTimeout(r, 200))
    const missed = [await send(carol, c, 'two'), await send(carol, c, 'three'), await send(carol, c, 'four')]
    const sa2 = await connect(w, alice) // reconnect
    const fresh = await send(carol, c, 'five'); await sa2.next((e) => e.t === 'message.new' && e.messageId === fresh.id)
    const sync = await alice.api.getMessages(c, { after: lastSeen })
    expect(sync.map((m) => m.id)).toEqual([...missed, fresh].map((m) => m.id))
    expect((await Promise.all(sync.map((m) => alice.client.decryptMessage(alice.id, m)))).map((m) => m.text)).toEqual(['two', 'three', 'four', 'five'])
    await closeAll(sa2)
  })
})

describe('multiple API instances (Redis pub/sub)', () => {
  it('an event produced on instance 1 reaches a socket connected to instance 2; presence is shared', async () => {
    w2 = await bootWorld({ dbName: w.dbName, storagePath: path.join(tmp, 'store') })
    const via2 = (u: TestUser) => connect(w2, { ...u, cookie: u.cookie } as TestUser)
    const sb = await via2(bob) // Bob is connected to instance 2
    const sa = await connect(w, alice) // Alice to instance 1
    await sb.next((e) => e.t === 'presence' && e.userId === alice.id && e.online) // presence crossed instances
    const m = await send(alice, ab, 'cross-instance') // REST call handled by instance 1
    expect(await sb.next((e) => e.t === 'message.new' && e.messageId === m.id)).toMatchObject({ conversationId: ab })
    expect(await sa.next((e) => e.t === 'message.new' && e.messageId === m.id)).toBeTruthy()
    await closeAll(sa, sb)
  })
})
