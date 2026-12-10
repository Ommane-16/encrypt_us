/** Audit hash chain, append-only enforcement and external checkpoints against REAL PostgreSQL. */
import { describe, it, expect, beforeAll, beforeEach } from 'vitest'
import { generateKeyPairSync } from 'crypto'
import * as fs from 'fs'
import * as path from 'path'
import { newDb } from '../../test/pg-harness'
import { migrationNames, MIGRATIONS_DIR } from '../../test/pg-global-setup'
import { AuditIntegrity, GENESIS, auditHashOf, checkpointHash, keyIdOf, type Checkpoint } from './audit-integrity'

const keyPair = () => { const k = generateKeyPairSync('ed25519'); return { privateKeyPem: k.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string, publicKeyPem: k.publicKey.export({ type: 'spki', format: 'pem' }) as string } }

describe('audit log integrity on PostgreSQL', () => {
  let pool: any, ai: AuditIntegrity
  const q = (sql: string, ...p: any[]) => pool.query(sql, p).then((r: any) => r.rows)
  const add = (n = 1, reason = 'x') => Promise.all(Array.from({ length: n }, (_, i) => q(`INSERT INTO "AuditLog"(id,"eventType",reason) VALUES (gen_random_uuid()::text,'TEST',$1)`, `${reason}-${i}`)))
  /** Privileged tampering: a DB superuser with triggers disabled (what the checkpoints exist to catch). */
  const privileged = async (sql: string) => { const c = await pool.connect(); try { await c.query('SET session_replication_role = replica'); await c.query(sql) } finally { await c.query('SET session_replication_role = DEFAULT').catch(() => {}); c.release() } }
  const reset = () => privileged('TRUNCATE "AuditLog" CASCADE')
  /** Admin who rewrites event `from` and recomputes every later hash, so the chain is internally consistent again. */
  const rewriteConsistently = (from: number, reasonSql: string) => privileged(`
    UPDATE "AuditLog" SET reason = ${reasonSql} WHERE seq = ${from};
    DO $$ DECLARE r record; prev text; BEGIN
      SELECT "eventHash" INTO prev FROM "AuditLog" WHERE seq = ${from - 1};
      prev := COALESCE(prev, repeat('0',64));
      FOR r IN SELECT * FROM "AuditLog" WHERE seq >= ${from} ORDER BY seq LOOP
        UPDATE "AuditLog" SET "previousEventHash" = prev,
          "eventHash" = audit_event_hash(r.seq, r.id, r."eventType", r."userId", r."mediaId", r."deviceId", r."sessionId", (SELECT reason FROM "AuditLog" WHERE id = r.id), r."ipAddress", r."timestamp", prev)
        WHERE id = r.id;
        SELECT "eventHash" INTO prev FROM "AuditLog" WHERE id = r.id;
      END LOOP; END $$;`)

  beforeAll(async () => { ({ pool } = await newDb()); ai = new AuditIntegrity((sql, p) => pool.query(sql, p).then((r: any) => r.rows)) })
  beforeEach(reset)

  describe('chain', () => {
    it('200 concurrent writers produce a gap-free, verifiable chain with an explicit genesis', async () => {
      await add(200)
      const rows = await q(`SELECT seq, "previousEventHash" ph FROM "AuditLog" ORDER BY seq`)
      expect(rows.map((r: any) => Number(r.seq))).toEqual(Array.from({ length: 200 }, (_, i) => i + 1))
      expect(rows[0].ph).toBe(GENESIS)
      expect(await ai.verifyChain()).toMatchObject({ ok: true, events: 200, headSeq: 200 })
    })
    it('an empty log verifies; the hash is reproducible outside SQL (independent verifier)', async () => {
      expect(await ai.verifyChain()).toMatchObject({ ok: true, events: 0 })
      await q(`INSERT INTO "AuditLog"(id,"eventType","userId","reason","ipAddress") VALUES ('e-1','LOGIN',NULL,$1,'203.0.113.9')`, `quote " back\\slash é ü`)
      await add(2)
      const rows = await q(`SELECT * FROM "AuditLog" ORDER BY seq`)
      for (const r of rows) expect(auditHashOf({ ...r, timestamp: r.timestamp })).toBe(r.eventHash)
    })
    it('normal UPDATE, DELETE and TRUNCATE are refused (append-only)', async () => {
      await add(3)
      await expect(q(`UPDATE "AuditLog" SET reason = 'x'`)).rejects.toThrow(/append-only/)
      await expect(q(`DELETE FROM "AuditLog"`)).rejects.toThrow(/append-only/)
      await expect(q(`TRUNCATE "AuditLog" CASCADE`)).rejects.toThrow(/append-only/)
      expect(await ai.verifyChain()).toMatchObject({ ok: true, events: 3 })
    })
    it('a failed transaction leaves no gap (sequence is assigned under the lock, rolled back with the tx)', async () => {
      await add(2)
      const c = await pool.connect(); try { await c.query('BEGIN'); await c.query(`INSERT INTO "AuditLog"(id,"eventType") VALUES ('rb','T')`); await c.query('ROLLBACK') } finally { c.release() }
      await add(1)
      expect((await q(`SELECT seq FROM "AuditLog" ORDER BY seq`)).map((r: any) => Number(r.seq))).toEqual([1, 2, 3])
      expect((await ai.verifyChain()).ok).toBe(true)
    })
  })

  describe('tamper detection by the verifier', () => {
    beforeEach(async () => { await add(20); expect((await ai.verifyChain()).ok).toBe(true) })
    const bad = async () => { const r = await ai.verifyChain(); expect(r.ok).toBe(false); return r as Extract<typeof r, { ok: false }> }
    it('modified content', async () => { await privileged(`UPDATE "AuditLog" SET reason = 'forged' WHERE seq = 7`); expect(await bad()).toMatchObject({ badSeq: 7, problem: 'event content modified' }) })
    it('modified hash', async () => { await privileged(`UPDATE "AuditLog" SET "eventHash" = repeat('a',64) WHERE seq = 9`); expect(await bad()).toMatchObject({ badSeq: 9 }) })
    it('deleted middle event', async () => { await privileged(`DELETE FROM "AuditLog" WHERE seq = 10`); expect(await bad()).toMatchObject({ badSeq: 11, problem: expect.stringMatching(/gap/) }) })
    it('deleted first event', async () => { await privileged(`DELETE FROM "AuditLog" WHERE seq = 1`); expect(await bad()).toMatchObject({ badSeq: 2, problem: 'events missing before this one' }) })
    it('reordered events', async () => {
      await privileged(`UPDATE "AuditLog" SET seq = 999 WHERE seq = 5; UPDATE "AuditLog" SET seq = 5 WHERE seq = 6; UPDATE "AuditLog" SET seq = 6 WHERE seq = 999;`)
      expect((await bad()).badSeq).toBeLessThanOrEqual(6)
    })
    it('forged event appended with a wrong previous hash', async () => {
      await privileged(`INSERT INTO "AuditLog"(id,"eventType",seq,"previousEventHash","eventHash") VALUES ('forged','X',21,repeat('b',64),repeat('c',64))`)
      expect(await bad()).toMatchObject({ badSeq: 21, problem: 'broken link to previous event' })
    })
    it('event written outside the chain (trigger bypassed)', async () => {
      await privileged(`INSERT INTO "AuditLog"(id,"eventType") VALUES ('sneaky','X')`)
      expect(await bad()).toMatchObject({ badSeq: null, problem: expect.stringMatching(/outside the hash chain/) })
    })
  })

  describe('external signed checkpoints', () => {
    const k1 = keyPair(), k2 = keyPair()
    const trust = (...ks: Array<ReturnType<typeof keyPair>>) => Object.fromEntries(ks.map((k) => [keyIdOf(k.publicKeyPem), k.publicKeyPem]))
    let cps: Checkpoint[]
    beforeEach(async () => {
      await add(10); const c1 = await ai.createCheckpoint(k1)
      await add(10); const c2 = await ai.createCheckpoint(k1, c1)
      await add(5);  const c3 = await ai.createCheckpoint(k1, c2)
      cps = [c1, c2, c3]
    })

    it('verifies a clean history; checkpoints form a linked, increasing sequence', async () => {
      expect(cps.map((c) => [c.seq, c.count])).toEqual([[10, 10], [20, 20], [25, 25]])
      expect(cps[0].prevCheckpointHash).toBe(GENESIS); expect(cps[1].prevCheckpointHash).toBe(checkpointHash(cps[0]))
      expect(await ai.verifyCheckpoints(cps, trust(k1))).toEqual({ ok: true })
    })
    it('KEY POINT: an admin who rewrites history and recomputes the whole chain passes the internal check but FAILS the checkpoints', async () => {
      await rewriteConsistently(7, `'nothing to see here'`)
      expect((await ai.verifyChain()).ok).toBe(true)                                   // internally consistent: the DB alone cannot tell
      expect(await ai.verifyCheckpoints(cps, trust(k1))).toMatchObject({ ok: false, index: 0, problem: 'history up to event 10 was rewritten' })
    })
    it('detects deletion of signed history even if the remaining chain is renumbered', async () => {
      await privileged(`DELETE FROM "AuditLog" WHERE seq = 3`)
      const r = await ai.verifyCheckpoints(cps, trust(k1)); expect(r.ok).toBe(false)
    })
    it('detects truncation of the tail below a checkpoint; events after the last checkpoint are an accepted blind spot until the next one', async () => {
      await privileged(`DELETE FROM "AuditLog" WHERE seq > 22`)
      expect(await ai.verifyCheckpoints(cps, trust(k1))).toMatchObject({ ok: false, index: 2, problem: 'event 25 no longer exists' })
      await reset(); await add(10); const c = await ai.createCheckpoint(k1); await add(3)
      await privileged(`DELETE FROM "AuditLog" WHERE seq > 11`)                       // only post-checkpoint events removed
      expect(await ai.verifyCheckpoints([c], trust(k1))).toEqual({ ok: true })
    })
    it('rejects tampered, re-ordered, missing or replayed checkpoints', async () => {
      expect(await ai.verifyCheckpoints([{ ...cps[0], seq: 9 }, cps[1]], trust(k1))).toMatchObject({ ok: false, index: 0, problem: 'signature invalid' })
      expect(await ai.verifyCheckpoints([cps[0], cps[2]], trust(k1))).toMatchObject({ ok: false, index: 1, problem: expect.stringMatching(/sequence broken/) })
      expect(await ai.verifyCheckpoints([cps[1], cps[0]], trust(k1))).toMatchObject({ ok: false })
      expect(await ai.verifyCheckpoints([cps[0], cps[0]], trust(k1))).toMatchObject({ ok: false, index: 1 })
    })
    it('signing-key rotation: old checkpoints verify while the old key is trusted, and fail once it is retired', async () => {
      await add(5); const c4 = await ai.createCheckpoint(k2, cps[2])
      expect(await ai.verifyCheckpoints([...cps, c4], trust(k1, k2))).toEqual({ ok: true })
      expect(await ai.verifyCheckpoints([...cps, c4], trust(k2))).toMatchObject({ ok: false, index: 0, problem: expect.stringMatching(/untrusted or retired/) })
      expect(await ai.verifyCheckpoints([...cps, c4], trust(k1))).toMatchObject({ ok: false, index: 3 })       // unknown key
      expect(await ai.verifyCheckpoints([{ ...c4, keyId: keyIdOf(k1.publicKeyPem) }], trust(k1))).toMatchObject({ ok: false })  // wrong key claimed
    })
    it('refuses to checkpoint a broken chain', async () => {
      await privileged(`UPDATE "AuditLog" SET reason = 'forged' WHERE seq = 4`)
      await expect(ai.createCheckpoint(k1)).rejects.toThrow(/broken chain/)
    })
  })

  describe('migration 5 on an EXISTING database', () => {
    it('chains pre-existing events in time order from genesis and keeps extending the chain', async () => {
      const { pool: p2 } = await newDb(true)
      const names = migrationNames(), run = (n: string) => p2.query(fs.readFileSync(path.join(MIGRATIONS_DIR, n, 'migration.sql'), 'utf8'))
      for (const n of names.filter((x) => parseInt(x) < 5)) await run(n)
      for (const [id, ts, ev] of [['c', '2026-01-03', 'THIRD'], ['a', '2026-01-01', 'FIRST'], ['b', '2026-01-02', 'SECOND']])
        await p2.query(`INSERT INTO "AuditLog"(id,"eventType","timestamp") VALUES ($1,$2,$3)`, [id, ev, ts])
      await run(names.find((x) => parseInt(x) === 5)!)
      const rows = (await p2.query(`SELECT id, seq, "previousEventHash" ph FROM "AuditLog" ORDER BY seq`)).rows
      expect(rows.map((r: any) => [r.id, Number(r.seq)])).toEqual([['a', 1], ['b', 2], ['c', 3]])
      expect(rows[0].ph).toBe(GENESIS)
      await p2.query(`INSERT INTO "AuditLog"(id,"eventType") VALUES ('d','NEW')`)
      const ai2 = new AuditIntegrity((sql, params) => p2.query(sql, params).then((r: any) => r.rows))
      expect(await ai2.verifyChain()).toMatchObject({ ok: true, events: 4, headSeq: 4 })
      await p2.end()
    })
  })
})
