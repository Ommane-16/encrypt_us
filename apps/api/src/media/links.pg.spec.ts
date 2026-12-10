/** Secure-link state machine against REAL PostgreSQL with real concurrent connections. */
import { describe, it, expect, beforeAll, beforeEach } from 'vitest'
import * as fs from 'fs'
import * as path from 'path'
import { BadRequestException, ForbiddenException, NotFoundException } from '@nestjs/common'
import * as C from '@encryptus/crypto'
import { makePgWorld, newDb, type PgWorld } from '../../test/pg-harness'
import { migrationNames, MIGRATIONS_DIR } from '../../test/pg-global-setup'

const IP = '203.0.113.7'
const PASS = 'SecretPassphrase123'
const burst = (n: number, fn: () => Promise<any>) => Promise.allSettled(Array.from({ length: n }, fn))
const ok = (r: PromiseSettledResult<any>[]) => r.filter((x) => x.status === 'fulfilled').length

describe('secure links on PostgreSQL', () => {
  let w: PgWorld, owner: string, mediaId: string, env: { iv: string; wrapped: string }
  beforeAll(async () => { w = await makePgWorld() })
  beforeEach(async () => {
    await w.reset()
    owner = await w.user('alice'); mediaId = await w.seedMedia(owner)
    env = await C.encryptFekWithSecret(C.generateFek(), C.generateLinkSecret(), mediaId)
  })
  const mk = (maxViews?: number, passphrase?: string, minutes = 60) => w.media.createAccessLink(mediaId, owner, minutes, maxViews, passphrase, env)

  describe('atomic view limits (25 simultaneous requests)', () => {
    for (const limit of [1, 2, 5]) {
      it(`limit ${limit}: exactly ${limit} succeed, DB count and audit agree, link ends exhausted`, async () => {
        const { linkId } = await mk(limit)
        const res = await burst(25, () => w.media.getAccessByLink(linkId, undefined, IP))
        expect(ok(res)).toBe(limit)
        for (const r of res) if (r.status === 'rejected') { expect(r.reason).toBeInstanceOf(ForbiddenException); expect(r.reason.message).toBe('ACCESS_DENIED') }
        const l = await w.link(linkId)
        expect(l.viewCount).toBe(limit)
        expect(l.status).toBe('ACCEPTED')
        expect((await w.audit('LINK_ACCESSED')).length).toBe(limit)
        await expect(w.media.getAccessByLink(linkId, undefined, IP)).rejects.toThrow('ACCESS_DENIED')
      })
    }
    it('unlimited links keep counting; each success is one view', async () => {
      const { linkId } = await mk()
      expect(ok(await burst(10, () => w.media.getAccessByLink(linkId, undefined, IP)))).toBe(10)
      expect((await w.link(linkId)).viewCount).toBe(10)
      expect((await w.link(linkId)).status).toBe('PENDING')
    })
    it('failed requests never consume a view (missing media file, wrong passphrase, expired)', async () => {
      const { linkId } = await mk(1, PASS)
      await expect(w.media.getAccessByLink(linkId, 'WrongPassphrase!', IP)).rejects.toThrow('ACCESS_DENIED')
      await expect(w.media.getAccessByLink(linkId, undefined, IP)).rejects.toThrow('PASSPHRASE_REQUIRED')
      expect((await w.link(linkId)).viewCount).toBe(0)
      const [m] = await w.q('SELECT "storagePath" FROM "Media" WHERE id=$1', mediaId)
      fs.renameSync(w.pathOf(m.storagePath), w.pathOf(m.storagePath) + '.gone')
      await expect(w.media.getAccessByLink(linkId, PASS, IP)).rejects.toThrow('ACCESS_DENIED')
      expect((await w.link(linkId)).viewCount).toBe(0) // authorised but file missing: no view consumed
      fs.renameSync(w.pathOf(m.storagePath) + '.gone', w.pathOf(m.storagePath))
      await expect(w.media.getAccessByLink(linkId, PASS, IP)).resolves.toBeTruthy()
      expect((await w.link(linkId)).viewCount).toBe(1)
    })
    it('expired links are rejected (database clock) and nothing is consumed', async () => {
      const { linkId } = await mk(3)
      await w.q(`UPDATE "Invitation" SET "expiresAt" = now() - interval '1 second' WHERE token=$1`, linkId)
      await expect(w.media.getAccessByLink(linkId, undefined, IP)).rejects.toThrow('ACCESS_DENIED')
      expect((await w.link(linkId)).viewCount).toBe(0)
    })
  })

  describe('passphrase lockout (persisted, race-safe)', () => {
    it('4 failures persist with audit rows; the 5th revokes permanently; the correct passphrase is then refused', async () => {
      const { linkId } = await mk(5, PASS)
      for (let i = 1; i <= 4; i++) {
        await expect(w.media.getAccessByLink(linkId, 'WrongPassphrase' + i, IP)).rejects.toThrow('ACCESS_DENIED')
        expect((await w.link(linkId)).failedAttempts).toBe(i) // survives: no rollback
      }
      expect((await w.audit('LINK_ACCESS_FAILED')).length).toBe(4)
      await expect(w.media.getAccessByLink(linkId, 'WrongPassphrase5', IP)).rejects.toThrow('ACCESS_DENIED')
      const l = await w.link(linkId)
      expect(l).toMatchObject({ status: 'REVOKED', failedAttempts: 5 }); expect(l.revokedAt).toBeTruthy()
      const sv = await w.audit('SECURITY_VIOLATION'); expect(sv.length).toBe(1); expect(sv[0].reason).toContain('Too many failed passphrase attempts')
      expect(sv[0].ipAddress).toBe(IP)
      await expect(w.media.getAccessByLink(linkId, PASS, IP)).rejects.toThrow('ACCESS_DENIED')
      expect((await w.link(linkId)).viewCount).toBe(0)
    })
    it('20 simultaneous wrong guesses: exactly 5 counted, one revocation event, link dead', async () => {
      const { linkId } = await mk(5, PASS)
      await burst(20, () => w.media.getAccessByLink(linkId, 'nope-nope-nope', IP))
      const l = await w.link(linkId)
      expect(l).toMatchObject({ status: 'REVOKED', failedAttempts: 5 })
      expect((await w.audit('SECURITY_VIOLATION')).length).toBe(1)
      expect((await w.audit('LINK_ACCESS_FAILED')).length).toBe(4)
    })
    it('correct passphrases racing the lockout (30 interleavings): invariants hold for EVERY ordering', async () => {
      for (let round = 0; round < 30; round++) {
        const { linkId } = await mk(3, PASS)
        for (let i = 0; i < 4; i++) await w.media.getAccessByLink(linkId, 'wrong-wrong-' + i, IP).catch(() => {})
        const res = await Promise.allSettled([
          ...Array.from({ length: 6 }, () => w.media.getAccessByLink(linkId, PASS, IP)),
          w.media.getAccessByLink(linkId, 'wrong-final-one', IP),
          ...Array.from({ length: 6 }, () => w.media.getAccessByLink(linkId, PASS, IP)),
        ])
        const l = await w.link(linkId), served = ok(res)
        expect(served).toBeLessThanOrEqual(3)                  // never above the view limit
        expect(l.viewCount).toBe(served)                       // DB count == what was actually served
        expect(l.failedAttempts).toBeGreaterThanOrEqual(4)     // an earlier failure is never erased by a concurrent success
        expect(l.failedAttempts).toBeLessThanOrEqual(5)
        if (l.failedAttempts === 5) expect(l.status).toBe('REVOKED')           // 5th failure => permanently revoked
        if (l.status === 'ACCEPTED') expect(l.viewCount).toBe(3)               // exhausted only at the limit
        if (l.status === 'PENDING') expect(l.viewCount).toBeLessThan(3)
        const violations = (await w.q('SELECT count(*)::int c FROM "AuditLog" WHERE "eventType"=$1', 'SECURITY_VIOLATION'))[0].c
        const revokedByLockout = (await w.q('SELECT count(*)::int c FROM "Invitation" WHERE status=$1 AND "failedAttempts"=5', 'REVOKED'))[0].c
        expect(violations).toBe(revokedByLockout)              // exactly one persisted audit event per lockout
        if (l.status !== 'PENDING') await expect(w.media.getAccessByLink(linkId, PASS, IP)).rejects.toThrow('ACCESS_DENIED') // never reusable
      }
    })
    it('stores Argon2id with unique salts; legacy SHA-256 hashes are not accepted', async () => {
      const a = await mk(2, PASS), b = await mk(2, PASS)
      const [la, lb] = [await w.link(a.linkId), await w.link(b.linkId)]
      expect(la.passphraseHash).toMatch(/^\$argon2id\$/); expect(la.passphraseHash).not.toBe(lb.passphraseHash)
      await w.q(`UPDATE "Invitation" SET "passphraseHash"=$1 WHERE token=$2`, require('crypto').createHash('sha256').update(PASS).digest('hex'), a.linkId)
      await expect(w.media.getAccessByLink(a.linkId, PASS, IP)).rejects.toThrow('ACCESS_DENIED')
    })
    it('rejects weak/oversized passphrases at creation', async () => {
      await expect(mk(1, 'short')).rejects.toThrow(/between 8 and 128/)
      await expect(mk(1, 'x'.repeat(200))).rejects.toThrow(/between 8 and 128/)
    })
  })

  describe('revocation, atomicity and generic errors', () => {
    it('owner can revoke; non-owner cannot; revoked link is dead; revoke is audited', async () => {
      const { linkId } = await mk(5)
      const other = await w.user('mallory')
      await expect(w.media.revokeLink(linkId, other)).rejects.toThrow(NotFoundException)
      await expect(w.media.revokeLink('not-a-token', owner)).rejects.toThrow(NotFoundException)
      expect((await w.link(linkId)).status).toBe('PENDING')
      await expect(w.media.revokeLink(linkId, owner)).resolves.toEqual({ revoked: true })
      await expect(w.media.getAccessByLink(linkId, undefined, IP)).rejects.toThrow('ACCESS_DENIED')
      expect((await w.audit('LINK_REVOKED')).length).toBe(1)
      await expect(w.media.revokeLink(linkId, owner)).rejects.toThrow(NotFoundException) // idempotent-safe
    })
    it('state change and audit row are one atomic unit: if the audit insert fails, no view is consumed', async () => {
      const { linkId } = await mk(1)
      await w.q(`CREATE FUNCTION boom() RETURNS trigger AS $$ BEGIN RAISE EXCEPTION 'audit unavailable'; END $$ LANGUAGE plpgsql`)
      await w.q(`CREATE TRIGGER boom BEFORE INSERT ON "AuditLog" FOR EACH ROW WHEN (NEW."eventType" = 'LINK_ACCESSED') EXECUTE FUNCTION boom()`)
      await expect(w.media.getAccessByLink(linkId, undefined, IP)).rejects.toThrow()
      expect(await w.link(linkId)).toMatchObject({ viewCount: 0, status: 'PENDING' })
      await w.q('DROP TRIGGER boom ON "AuditLog"')
      await expect(w.media.getAccessByLink(linkId, undefined, IP)).resolves.toBeTruthy()
      expect((await w.link(linkId)).viewCount).toBe(1)
    })
    it('all denial reasons return the identical external error', async () => {
      const msgs = new Set<string>()
      const expired = await mk(2); await w.q(`UPDATE "Invitation" SET "expiresAt"=now()-interval '1 s' WHERE token=$1`, expired.linkId)
      const revoked = await mk(2); await w.media.revokeLink(revoked.linkId, owner)
      const spent = await mk(1); await w.media.getAccessByLink(spent.linkId, undefined, IP)
      const wrong = await mk(2, PASS)
      for (const t of [expired.linkId, revoked.linkId, spent.linkId, 'f'.repeat(64), 'garbage'])
        await w.media.getAccessByLink(t, undefined, IP).catch((e) => msgs.add(e.message))
      await w.media.getAccessByLink(wrong.linkId, 'wrongwrongwrong', IP).catch((e) => msgs.add(e.message))
      expect([...msgs]).toEqual(['ACCESS_DENIED'])
    })
    it('database constraints reject impossible link state', async () => {
      const { linkId } = await mk(2)
      await expect(w.q(`UPDATE "Invitation" SET "viewCount" = -1 WHERE token=$1`, linkId)).rejects.toThrow(/check constraint/)
      await expect(w.q(`UPDATE "Invitation" SET "maxViews" = 0 WHERE token=$1`, linkId)).rejects.toThrow(/check constraint/)
      await expect(w.q(`UPDATE "Invitation" SET status = 'BOGUS' WHERE token=$1`, linkId)).rejects.toThrow(/check constraint/)
    })
  })

  describe('end-to-end encrypted media via link (real crypto, real DB)', () => {
    it('serves ciphertext + link envelope only; the file key never appears in the response; the fragment secret decrypts', async () => {
      const data = crypto.getRandomValues(new Uint8Array(5000)), fek = C.generateFek(), id = crypto.randomUUID()
      const ct = await C.encryptFile(data, fek, id)
      const [m] = [await (async () => { const mid = await w.seedMedia(owner, { ciphertext: Buffer.from(ct) }); await w.q('UPDATE "Media" SET id=$1 WHERE id=$2', id, mid); return mid })()]
      void m
      const secret = C.generateLinkSecret(), env = await C.encryptFekWithSecret(fek, secret, id)
      await expect(w.media.createAccessLink(id, owner, 30, 1)).rejects.toThrow(/linkEnvelope is required/)
      await expect(w.media.createAccessLink(id, owner, 30, 1, undefined, { iv: 'x', wrapped: 'y' })).rejects.toThrow(BadRequestException)
      const mallory = await w.user('mallory')
      await expect(w.media.createAccessLink(id, mallory, 30, 1, undefined, env)).rejects.toThrow(ForbiddenException) // only the owner can mint links
      const { linkId } = await w.media.createAccessLink(id, owner, 30, 1, undefined, env)
      const payload: any = await w.media.getAccessByLink(linkId, undefined, IP)
      expect(payload.keyMaterial).toBeUndefined()
      const wire = JSON.stringify(payload)
      expect(wire).not.toContain(C.b64(fek)); expect(wire).not.toContain(C.b64(secret))
      const k2 = await C.decryptFekWithSecret(payload.linkEnvelope, secret, id)
      expect(wire).not.toContain('"ciphertext"') // the ciphertext is streamed separately, never inlined
      const o = await w.media.openLinkCiphertext(linkId, payload.download.token)
      const parts: Buffer[] = []; for await (const c of o.open(0, o.size - 1)) parts.push(c as Buffer)
      expect(await C.decryptFile(new Uint8Array(Buffer.concat(parts)), k2, id)).toEqual(data)
      await expect(w.media.getAccessByLink(linkId, undefined, IP)).rejects.toThrow('ACCESS_DENIED') // one view only
    })
  })

  describe('migration 2 on an EXISTING database', () => {
    it('backfills link state, revokes SHA-256-protected links, leaves other invitation types untouched', async () => {
      const { pool, name } = await newDb(true)
      const names = migrationNames(), run = (n: string) => pool.query(fs.readFileSync(path.join(MIGRATIONS_DIR, n, 'migration.sql'), 'utf8'))
      for (const n of names.filter((x) => parseInt(x) < 2)) await run(n)
      await pool.query(`INSERT INTO "User"(id,email,username,"passwordHash",name,"updatedAt") VALUES ('u','u@t','u','x','U',now())`)
      const ins = (id: string, type: string, status: string, msg: string | null) => pool.query(`INSERT INTO "Invitation"(id,"senderId",type,token,status,"expiresAt",message) VALUES ($1,'u',$2,$1,$3,now()+interval '1 day',$4)`, [id, type, status, msg])
      await ins('plain', 'SECURE_LINK', 'PENDING', JSON.stringify({ maxViews: 3, accessCount: 1, failedAttempts: 2, passphraseHash: null, linkEnvelope: { iv: 'a', wrapped: 'b' } }))
      await ins('withpass', 'SECURE_LINK', 'PENDING', JSON.stringify({ maxViews: 2, accessCount: 0, failedAttempts: 0, passphraseHash: 'abc123' }))
      await ins('email', 'EMAIL', 'PENDING', 'Hello, you have secure media')
      await run(names.find((x) => parseInt(x) === 2)!)
      const row = async (id: string) => (await pool.query('SELECT * FROM "Invitation" WHERE id=$1', [id])).rows[0]
      expect(await row('plain')).toMatchObject({ maxViews: 3, viewCount: 1, failedAttempts: 2, status: 'PENDING', passphraseHash: null, linkEnvelope: { iv: 'a', wrapped: 'b' } })
      expect(await row('withpass')).toMatchObject({ status: 'REVOKED', passphraseHash: null }); expect((await row('withpass')).revokedAt).toBeTruthy()
      expect(await row('email')).toMatchObject({ message: 'Hello, you have secure media', status: 'PENDING', viewCount: 0, maxViews: null })
      await pool.end(); void name
    })
  })
})
