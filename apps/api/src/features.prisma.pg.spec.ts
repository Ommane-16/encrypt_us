/** Conversation / notification / profile features over HTTP on the REAL stack (Prisma Client + PostgreSQL). */
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import request from 'supertest'
import { bootRealApp } from '../test/prisma-harness'

const ORIGIN = 'http://localhost:3001', PW = 'correct-horse-battery'
let n = 0
const ip = () => `10.8.${(n >> 8) & 255}.${n++ & 255}`

describe('messaging, notifications and profile features on the real stack', () => {
  let app: any, pool: any, http: () => any
  const q = (sql: string, ...p: any[]) => pool.query(sql, p).then((r: any) => r.rows)
  type S = { cookie: string; csrf: string; id: string }
  const call = (m: 'get' | 'post' | 'patch' | 'delete', path: string, s?: Partial<S>, noCsrf = false) => {
    let r = (request(http()) as any)[m](`/api${path}`).set('X-Forwarded-For', ip()).set('Origin', ORIGIN)
    if (s?.cookie) r = r.set('Cookie', s.cookie)
    return s?.csrf && !noCsrf ? r.set('X-CSRF-Token', s.csrf) : r
  }
  const reg = async (name: string): Promise<S> => { const r = await call('post', '/auth/register').send({ email: `${name}@example.test`, username: name, password: PW, name }); return { cookie: r.headers['set-cookie'][0].split(';')[0], csrf: r.body.csrfToken, id: r.body.user.id } }
  let A: S, B: S, E: S, conv: string

  beforeAll(async () => {
    ;({ app, pool, http } = await bootRealApp())
    A = await reg('alice'); B = await reg('bob'); E = await reg('eve')
    const c = await call('post', '/conversations', A).send({ type: 'DIRECT', memberIds: [B.id] }); expect(c.status).toBe(201); conv = c.body.id
  }, 60000)
  afterAll(async () => { await app?.close(); await pool?.end() })

  it('all new endpoints need a session; mutating ones also need the CSRF token', async () => {
    for (const [m, p] of [['post', `/conversations/${conv}/read`], ['patch', `/conversations/${conv}/preferences`], ['get', '/notifications'], ['post', '/notifications/read-all'], ['patch', '/users/me']] as const)
      expect((await call(m, p)).status).toBe(401)
    expect((await call('post', `/conversations/${conv}/read`, B, true)).status).toBe(403)
    expect((await call('patch', '/users/me', B, true).send({ name: 'x' })).status).toBe(403)
  })
  /** Inserts a structurally valid SECURE_TEXT row (these tests are about counting/deleting, not cryptography; crypto is covered by messages.integration.pg.spec). */
  const seed = async (sender: { id: string }, marker: string) => {
    const id = crypto.randomUUID()
    await q(`INSERT INTO "Message"(id,"conversationId","senderId",type,"encryptionVersion",ciphertext,iv,"senderKeyId",signature,"signedAt","updatedAt") VALUES ($1,$2,$3,'SECURE_TEXT',1,$4,'AAAAAAAAAAAAAAAA',$5,'sig',now(),now())`, id, conv, sender.id, Buffer.from(marker).toString('base64'), crypto.randomUUID())
    await q(`INSERT INTO "MessageEnvelope"(id,"messageId","recipientId","recipientKeyId","ephemeralPublicKey",salt,iv,"wrappedKey") VALUES ($1,$2,$3,$4,'e','s','i','w')`, crypto.randomUUID(), id, sender.id, crypto.randomUUID())
    return id
  }
  it('plaintext messages are refused with a clear error', async () => {
    const r = await call('post', `/conversations/${conv}/messages`, A).send({ type: 'TEXT', content: 'hello' })
    expect(r.status).toBe(400); expect(JSON.stringify(r.body)).toContain('PLAINTEXT_DISABLED')
  })
  it('unread counts are per member, reset on read, and exclude my own and deleted messages', async () => {
    for (let i = 0; i < 3; i++) await seed(A, `hello ${i}`)
    const bob = (await call('get', '/conversations', B)).body.find((c: any) => c.id === conv)
    const alice = (await call('get', '/conversations', A)).body.find((c: any) => c.id === conv)
    expect(bob.unreadCount).toBe(3); expect(alice.unreadCount).toBe(0)
    expect((await call('post', `/conversations/${conv}/read`, E)).status).toBe(403)
    expect((await call('post', `/conversations/${conv}/read`, B)).status).toBe(201)
    expect((await call('get', '/conversations', B)).body.find((c: any) => c.id === conv).unreadCount).toBe(0)
    await new Promise((r) => setTimeout(r, 20)); await seed(A, 'new one')
    expect((await call('get', '/conversations', B)).body.find((c: any) => c.id === conv).unreadCount).toBe(1)
  })
  it('pin/mute are strictly per member and validated', async () => {
    expect((await call('patch', `/conversations/${conv}/preferences`, B).send({ isPinned: true })).status).toBe(200)
    expect((await call('get', '/conversations', B)).body.find((c: any) => c.id === conv)).toMatchObject({ isPinned: true, isMuted: false })
    expect((await call('get', '/conversations', A)).body.find((c: any) => c.id === conv)).toMatchObject({ isPinned: false })
    expect((await call('patch', `/conversations/${conv}/preferences`, B).send({ isPinned: 'yes' })).status).toBe(400)
    expect((await call('patch', `/conversations/${conv}/preferences`, B).send({})).status).toBe(400)
    expect((await call('patch', `/conversations/${conv}/preferences`, E).send({ isMuted: true })).status).toBe(403)
  })
  it('only the sender can delete a message; text is erased everywhere; the action is audited and idempotent', async () => {
    const m = { body: { id: await seed(A, 'secret text') } }
    expect((await call('delete', `/conversations/${conv}/messages/${m.body.id}`, B)).status).toBe(403)
    expect((await call('delete', `/conversations/${conv}/messages/${m.body.id}`, E)).status).toBe(403)
    expect((await call('delete', `/conversations/${conv}/messages/${m.body.id}`, A)).status).toBe(200)
    expect((await call('delete', `/conversations/${conv}/messages/${m.body.id}`, A)).status).toBe(200)
    expect((await q(`SELECT content, "isDeleted" d FROM "Message" WHERE id=$1`, m.body.id))[0]).toMatchObject({ content: null, d: true })
    expect(JSON.stringify((await call('get', `/conversations/${conv}/messages`, B)).body)).not.toContain(Buffer.from('secret text').toString('base64'))
    expect((await q(`SELECT count(*)::int n FROM "AuditLog" WHERE "eventType"='MESSAGE_DELETED'`))[0].n).toBe(1)
    expect((await call('delete', `/conversations/${conv}/messages/00000000-0000-0000-0000-000000000000`, A)).status).toBe(404)
  })
  it('notifications: own only, read state is owner-scoped (no IDOR), read-all works', async () => {
    await q(`INSERT INTO "Notification"(id,"userId",type,title,message,metadata) VALUES ('n1',$1,'KEY_CHANGED','Key changed','x','{"peerId":"p"}'), ('n2',$1,'KEY_CHANGED','Key changed','y',NULL), ('n3',$2,'KEY_CHANGED','Other','z',NULL)`, B.id, A.id)
    const list = (await call('get', '/notifications', B)).body
    expect(list.unread).toBe(2); expect(list.items.map((i: any) => i.id).sort()).toEqual(['n1', 'n2']); expect(list.items.find((i: any) => i.id === 'n1').metadata).toEqual({ peerId: 'p' })
    expect((await call('post', '/notifications/n3/read', B)).status).toBe(404)
    expect((await q(`SELECT "isRead" r FROM "Notification" WHERE id='n3'`))[0].r).toBe(false)
    expect((await call('post', '/notifications/n1/read', B)).status).toBe(201)
    expect((await call('post', '/notifications/read-all', B)).body).toEqual({ read: 1 })
    expect((await call('get', '/notifications', B)).body.unread).toBe(0)
  })
  it('profile update validates input; user search resists directory harvesting', async () => {
    expect((await call('patch', '/users/me', B).send({ name: '  Robert  ' })).body).toMatchObject({ name: 'Robert' })
    for (const name of ['', '   ', 'x'.repeat(101), 5, null]) expect((await call('patch', '/users/me', B).send({ name })).status).toBe(400)
    expect((await call('get', '/users/search?q=al', B)).body).toEqual([])
    expect((await call('get', '/users/search?q=ali', B)).body.map((u: any) => u.username)).toEqual(['alice'])
    expect((await call('get', '/users/search?q=example', B)).body).toEqual([])
    expect((await call('get', '/users/search?q=alice@example.test', B)).body.map((u: any) => u.username)).toEqual(['alice'])
    expect(JSON.stringify((await call('get', '/users/search?q=ali', B)).body)).not.toMatch(/passwordHash|alice@example/)
  })
})
