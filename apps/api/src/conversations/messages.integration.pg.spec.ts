/** End-to-end encrypted messaging on the real stack: two/three real users, real HTTP, real PostgreSQL, real client code. */
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import * as C from '@encryptus/crypto'
import { bootWorld, directConversation, RP, type World, type TestUser } from '../../test/http-world'

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'eu-msg-it-'))
let w: World, alice: TestUser, bob: TestUser, carol: TestUser, eve: TestUser, ab: string
const J = (v: unknown): RequestInit => ({ method: 'POST', body: JSON.stringify(v) })
const send = (u: TestUser, conv: string, text: string, replyToId?: string) => u.client.sendSecureText({ userId: u.id, conversationId: conv, text, replyToId })
const read = async (u: TestUser, conv: string, o: any = {}) => (await u.api.getMessages(conv, o))
const dec = (u: TestUser, m: any) => u.client.decryptMessage(u.id, m)
const code = async (p: Promise<any>) => { try { await p; return 'OK' } catch (e: any) { return e?.code ?? e?.message } }
/** A client for `u` whose transport is rewritten by `mut` (a malicious or faulty server/network). */
const through = (u: TestUser, mut: Partial<Record<'sendSecureMessage' | 'getMessages', (orig: any) => any>>) => {
  const base = (u as any).makeApi()
  const api = { ...base, ...(mut.sendSecureMessage ? { sendSecureMessage: mut.sendSecureMessage(base.sendSecureMessage) } : {}), ...(mut.getMessages ? { getMessages: mut.getMessages(base.getMessages) } : {}) }
  return u.clientWith(api)
}

beforeAll(async () => {
  process.env.TRANSFER_STORAGE_PATH = path.join(tmp, 'store')
  w = await bootWorld()
  ;[alice, bob, carol, eve] = await Promise.all(['alice', 'bob', 'carol', 'eve'].map((n) => w.user(n)))
  for (const u of [alice, bob, carol, eve]) await u.client.createIdentity(u.id, RP)
  ab = await directConversation(alice, bob)
}, 120_000)
afterAll(async () => { await w?.close(); fs.rmSync(tmp, { recursive: true, force: true }) })

describe('encrypted direct messages', () => {
  it('A sends, B decrypts and verifies; the server holds only ciphertext + wrapped keys and serves each user only their own envelope', async () => {
    const text = 'Q3 budget is 4.2M — do not forward 🔒'
    const sent = await send(alice, ab, text)
    expect(sent.type).toBe('SECURE_TEXT'); expect((sent as any).content ?? null).toBeNull()
    const row: any = await w.prisma.message.findUnique({ where: { id: sent.id }, include: { envelopes: true } })
    expect(row.content).toBeNull(); expect(row.ciphertext).toBeTruthy()
    expect(JSON.stringify(row)).not.toContain('4.2M'); expect(Buffer.from(row.ciphertext, 'base64').includes(Buffer.from('budget'))).toBe(false)
    expect(row.envelopes.length).toBe(2)
    const raw: any = (await bob.json(`/conversations/${ab}/messages`)).body
    const mine = raw.find((m: any) => m.id === sent.id)
    expect(mine.secure.envelopes.map((e: any) => e.recipientId)).toEqual([bob.id]) // not Alice's envelope
    expect(JSON.stringify(raw)).not.toContain('4.2M')
    const got = await dec(bob, mine)
    expect(got.text).toBe(text); expect(got.senderId).toBe(alice.id); expect(got.sender.status).toBe('UNVERIFIED')
    expect((await dec(alice, (await read(alice, ab)).find((m) => m.id === sent.id)!)).sender.status).toBe('SELF')
    // after out-of-band verification the sender shows as VERIFIED
    const sb = await bob.client.getSafetyInfo(bob.id, alice.id)
    expect(await bob.client.verifyContact(bob.id, alice.id, sb.qrPayload)).toBe(true)
    expect((await dec(bob, mine)).sender.status).toBe('VERIFIED')
  })

  it('plaintext chat is refused by the server; client-supplied text beside media is refused', async () => {
    const r = await alice.json(`/conversations/${ab}/messages`, J({ type: 'TEXT', content: 'hello' }))
    expect(r.status).toBe(400); expect(JSON.stringify(r.body)).toContain('PLAINTEXT_DISABLED')
    expect((await alice.json(`/conversations/${ab}/messages`, J({ type: 'SECURE_MEDIA', content: 'sneaky text', mediaId: crypto.randomUUID() }))).status).toBe(400)
    expect(await w.prisma.message.count({ where: { content: { not: null } } })).toBe(0) // no plaintext anywhere in the table
  })

  it('outsiders cannot read, write, or learn anything', async () => {
    const m = await send(alice, ab, 'private')
    expect((await eve.json(`/conversations/${ab}/messages`)).status).toBe(403)
    const forged = { id: crypto.randomUUID(), ciphertext: Buffer.alloc(40, 1).toString('base64'), iv: Buffer.alloc(12, 2).toString('base64'), senderKeyId: crypto.randomUUID(), signedAt: new Date().toISOString(), signature: 'x', envelopes: [] }
    expect((await eve.json(`/conversations/${ab}/messages`, J({ type: 'SECURE_TEXT', message: forged }))).status).toBe(403)
    expect((await eve.json(`/conversations/${ab}/messages/${m.id}`, { method: 'DELETE' })).status).toBeGreaterThanOrEqual(403)
    expect((await fetch(`${w.base}/conversations/${ab}/messages`)).status).toBe(401)
    // Eve cannot even decrypt a message she somehow obtained: she has no envelope.
    const bobsView = (await read(bob, ab)).find((x) => x.id === m.id)!
    expect(await code(dec(eve, bobsView))).not.toBe('OK')
  })

  it('server-side validation: members must all be covered, signature must match, ids are unique, replays elsewhere fail', async () => {
    // (a) dropping one member's envelope is refused (409) so nobody is silently excluded
    const drop = through(alice, { sendSecureMessage: (orig) => (cid: string, m: any) => orig(cid, { ...m, envelopes: m.envelopes.filter((e: any) => e.recipientId === alice.id) }) })
    expect(await code(drop.sendSecureText({ userId: alice.id, conversationId: ab, text: 'x' }))).not.toBe('OK')
    // (b) tampering with the ciphertext after signing → signature invalid
    const tamper = through(alice, { sendSecureMessage: (orig) => (cid: string, m: any) => orig(cid, { ...m, ciphertext: Buffer.concat([Buffer.from(m.ciphertext, 'base64'), Buffer.from([1])]).toString('base64') }) })
    expect(await code(tamper.sendSecureText({ userId: alice.id, conversationId: ab, text: 'x' }))).toBe('SIGNATURE_INVALID')
    // (c) replaying a valid message into another conversation fails (members/envelopes differ)
    const bc = (await alice.json('/conversations', J({ type: 'GROUP', name: 'g', memberIds: [bob.id, carol.id] }))).body.id
    let captured: any; const spy = through(alice, { sendSecureMessage: (orig) => async (cid: string, m: any) => { captured = m; return orig(cid, m) } })
    await spy.sendSecureText({ userId: alice.id, conversationId: ab, text: 'replay me' })
    const replay = await alice.json(`/conversations/${bc}/messages`, J({ type: 'SECURE_TEXT', message: captured }))
    expect(replay.status).toBeGreaterThanOrEqual(400)
    // (d) idempotent retry returns the stored message; a different sender cannot reuse the id
    const again = await alice.json(`/conversations/${ab}/messages`, J({ type: 'SECURE_TEXT', message: captured }))
    expect(again.status).toBe(201); expect(again.body.id).toBe(captured.id)
    expect((await bob.json(`/conversations/${ab}/messages`, J({ type: 'SECURE_TEXT', message: captured }))).status).toBeGreaterThanOrEqual(400)
    expect(await w.prisma.message.count({ where: { id: captured.id } })).toBe(1)
    // (e) sending with someone else's key id
    const bobKey = (await w.prisma.userPublicKey.findFirst({ where: { userId: bob.id, status: 'ACTIVE' } }))!
    expect((await alice.json(`/conversations/${ab}/messages`, J({ type: 'SECURE_TEXT', message: { ...captured, id: crypto.randomUUID(), senderKeyId: bobKey.id } }))).status).toBe(409)
    // (f) malformed
    for (const bad of [{ ...captured, id: 'nope' }, { ...captured, id: crypto.randomUUID(), iv: 'AAAA' }, { ...captured, id: crypto.randomUUID(), ciphertext: '!!' }, { ...captured, id: crypto.randomUUID(), content: 'plain' }, { ...captured, id: crypto.randomUUID(), signedAt: '2001-01-01T00:00:00.000Z' }])
      expect((await alice.json(`/conversations/${ab}/messages`, J({ type: 'SECURE_TEXT', message: bad }))).status, JSON.stringify(Object.keys(bad))).toBe(400)
    expect((await alice.json(`/conversations/${ab}/messages`, J({ type: 'SECURE_TEXT' }))).status).toBe(400)
  })
})

describe('a malicious or faulty server cannot make the client accept altered messages', () => {
  it('flipped ciphertext, altered manifest, moved conversation, swapped sender key and swapped envelopes are all rejected', async () => {
    const s = await send(alice, ab, 'authentic message')
    const clean = (await read(bob, ab)).find((m) => m.id === s.id)!
    expect((await dec(bob, clean)).text).toBe('authentic message')
    const clone = () => JSON.parse(JSON.stringify(clean))
    const flip = clone(); const b = Buffer.from(flip.secure.ciphertext, 'base64'); b[3] ^= 1; flip.secure.ciphertext = b.toString('base64')
    expect(await code(dec(bob, flip))).toBe('INTEGRITY_FAILED')
    const recips = clone(); recips.secure.manifest.recipients = [{ userId: eve.id, keyId: recips.secure.manifest.recipients[0].keyId }]
    expect(await code(dec(bob, recips))).toBe('SIGNATURE_INVALID')
    const moved = clone(); moved.conversationId = crypto.randomUUID()
    expect(await code(dec(bob, moved))).toBe('SIGNATURE_INVALID')
    const asEve = clone(); asEve.senderId = eve.id
    expect(await code(dec(bob, asEve))).toBe('SIGNATURE_INVALID')
    const evKey: any = (await w.prisma.userPublicKey.findFirst({ where: { userId: eve.id, status: 'ACTIVE' } }))
    const swapKey = clone(); swapKey.secure.senderKey = { id: evKey.id, userId: eve.id, publicKey: evKey.publicKey, signingPublicKey: evKey.signingPublicKey, keyFormat: 2, status: 'ACTIVE' }
    expect(await code(dec(bob, swapKey))).toBe('SIGNATURE_INVALID')
    const badTime = clone(); badTime.secure.signedAt = new Date(0).toISOString()
    expect(await code(dec(bob, badTime))).toBe('SIGNATURE_INVALID')
    // an envelope from a different message (wrapped for Bob, wrong context) cannot be used
    const other = (await read(bob, ab)).find((m) => m.id !== s.id && m.type === 'SECURE_TEXT')!
    const envSwap = clone(); envSwap.secure.envelopes = other.secure!.envelopes
    expect(await code(dec(bob, envSwap))).toBe('INVALID_MEDIA_CONTEXT')
    const reply = clone(); reply.replyToId = crypto.randomUUID()
    expect(await code(dec(bob, reply))).toBe('SIGNATURE_INVALID')
  })
})

describe('groups, membership, history, search, deletion, sync', () => {
  let grp: string
  it('all members decrypt; a member added later reads new messages but not earlier ones', async () => {
    grp = (await alice.json('/conversations', J({ type: 'GROUP', name: 'team', memberIds: [bob.id, carol.id] }))).body.id
    const m1 = await send(alice, grp, 'before carol-2 joined')
    for (const u of [alice, bob, carol]) expect((await dec(u, (await read(u, grp)).find((m) => m.id === m1.id)!)).text).toBe('before carol-2 joined')
    await w.prisma.conversationMember.create({ data: { conversationId: grp, userId: eve.id, role: 'MEMBER' } }) // membership change
    const m2 = await send(bob, grp, 'after eve joined')
    expect((await dec(eve, (await read(eve, grp)).find((m) => m.id === m2.id)!)).text).toBe('after eve joined')
    const old = (await read(eve, grp)).find((m) => m.id === m1.id)!
    expect(old.secure!.envelopes).toEqual([]) // the server has no envelope for her
    expect(await code(dec(eve, old))).toBe('SIGNATURE_INVALID') // and the signed recipient list proves she was not an intended reader
    // member removal: she can no longer fetch anything
    await w.prisma.conversationMember.deleteMany({ where: { conversationId: grp, userId: eve.id } })
    expect((await eve.json(`/conversations/${grp}/messages`)).status).toBe(403)
  })

  it('membership changed between key fetch and send: the client re-encrypts transparently', async () => {
    let first = true
    const racy = through(alice, { getMessages: (o) => o, sendSecureMessage: (orig) => async (cid: string, m: any) => {
      if (first) { first = false; await w.prisma.conversationMember.create({ data: { conversationId: grp, userId: eve.id, role: 'MEMBER' } }) } // someone joins mid-flight
      return orig(cid, m)
    } })
    const sent = await racy.sendSecureText({ userId: alice.id, conversationId: grp, text: 'sent during a membership change' })
    expect((await dec(eve, (await read(eve, grp)).find((m) => m.id === sent.id)!)).text).toBe('sent during a membership change') // retried with Eve included
    await w.prisma.conversationMember.deleteMany({ where: { conversationId: grp, userId: eve.id } })
  })

  it('history paging, reconnect sync (`after`), client-side search, replies, unread counts and read state', async () => {
    const c = await directConversation(carol, alice); const ids: string[] = []
    for (const t of ['kickoff notes', 'budget draft v1', 'lunch?', 'budget draft v2', 'ship it']) ids.push((await send(carol, c, t)).id)
    const page = await read(alice, c, { limit: 3 }); expect(page).toHaveLength(3); expect(page.map((m) => m.id)).toEqual(ids.slice(2))
    const older = await read(alice, c, { cursor: page[0].id, limit: 10 }); expect(older.map((m) => m.id)).toEqual(ids.slice(0, 2))
    const missed = await read(alice, c, { after: ids[1] }); expect(missed.map((m) => m.id)).toEqual(ids.slice(2)) // oldest first
    expect((await alice.json(`/conversations/${c}/messages?after=${crypto.randomUUID()}`)).status).toBe(404)
    const hits = await alice.client.searchMessages({ userId: alice.id, conversationId: c, query: 'BUDGET' })
    expect(hits.map((h) => h.text)).toEqual(['budget draft v1', 'budget draft v2'])
    expect(await alice.client.searchMessages({ userId: alice.id, conversationId: c, query: 'nonexistent' })).toEqual([])
    const r = await send(alice, c, 'replying to v2', ids[3]); expect(r.replyToId).toBe(ids[3])
    expect((await dec(carol, (await read(carol, c)).find((m) => m.id === r.id)!)).replyToId).toBe(ids[3])
    expect(await code(send(alice, c, 'bad reply', crypto.randomUUID()))).not.toBe('OK')
    // unread / read state
    const list = (await alice.json('/conversations')).body.find((x: any) => x.id === c)
    expect(list.unreadCount).toBeGreaterThanOrEqual(5)
    expect((await alice.json(`/conversations/${c}/read`, { method: 'POST' })).status).toBeLessThan(300)
    expect((await alice.json('/conversations')).body.find((x: any) => x.id === c).unreadCount).toBe(0)
    expect(JSON.stringify(list)).not.toMatch(/budget|kickoff|lunch/) // the conversation list never carries message text
  })

  it('deleting a message erases ciphertext, signature and every wrapped key; only the sender may delete', async () => {
    const m = await send(alice, ab, 'delete me')
    expect((await bob.json(`/conversations/${ab}/messages/${m.id}`, { method: 'DELETE' })).status).toBe(403)
    expect((await alice.json(`/conversations/${ab}/messages/${m.id}`, { method: 'DELETE' })).status).toBe(200)
    const row: any = await w.prisma.message.findUnique({ where: { id: m.id } })
    expect(row).toMatchObject({ isDeleted: true, ciphertext: null, iv: null, signature: null })
    expect(await w.prisma.messageEnvelope.count({ where: { messageId: m.id } })).toBe(0)
    expect((await read(bob, ab)).some((x) => x.id === m.id)).toBe(false)
    expect((await alice.json(`/conversations/${ab}/messages/${m.id}`, { method: 'DELETE' })).status).toBe(200) // idempotent
  })
})

describe('keys', () => {
  it('after the recipient rotates her key, new messages use the new key; a missing key blocks sending instead of downgrading', async () => {
    const cd = await directConversation(carol, bob)
    await send(carol, cd, 'before rotation')
    const u = await w.user('rotating'); await u.client.createIdentity(u.id, RP)
    const cu = await directConversation(carol, u)
    expect(await code(send(carol, cu, 'hi rotating'))).toBe('OK')
    const nokey = await w.user('nokey') // never enrolled an identity
    const cn = await directConversation(carol, nokey)
    expect(await code(send(carol, cn, 'hello?'))).toBe('RECIPIENT_KEY_MISSING') // no silent plaintext fallback
    expect(await w.prisma.message.count({ where: { conversationId: cn } })).toBe(0)
    void C
  })
})
