import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'crypto'
import type { SqlExec } from '../media/link.repository.js'

/**
 * Audit integrity tooling.
 *  - verifyChain(): recomputes the whole chain inside PostgreSQL (gaps, reordering, modified content, unchained rows).
 *  - createCheckpoint()/verifyCheckpoints(): Ed25519-signed snapshots (seq, head hash, row count) that MUST be stored OUTSIDE
 *    the database (WORM bucket, separate host, ticketing system). A database administrator who rewrites the entire chain
 *    consistently passes verifyChain() but cannot make previously exported checkpoints match: that is what they are for.
 *    Events written after the newest checkpoint are only as trustworthy as the database until the next checkpoint.
 *  - Keys are identified by keyId, and verification takes a SET of trusted public keys, so signing keys can be rotated
 *    (publish the new public key, keep old ones for verifying history, drop compromised ones).
 */
export const GENESIS = '0'.repeat(64)

export interface Checkpoint {
  v: 1; seq: number; eventHash: string; count: number; createdAt: string; prevCheckpointHash: string; keyId: string; signature: string
}
export type ChainResult =
  | { ok: true; events: number; headSeq: number; headHash: string }
  | { ok: false; badSeq: number | null; problem: string }

export const keyIdOf = (publicKeyPem: string) =>
  createHash('sha256').update(createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' })).digest('hex').slice(0, 16)

const payload = (c: Omit<Checkpoint, 'signature'>) =>
  Buffer.from(JSON.stringify(['encryptus-audit-checkpoint-v1', c.seq, c.eventHash, c.count, c.createdAt, c.prevCheckpointHash, c.keyId]))
export const checkpointHash = (c: Checkpoint) => createHash('sha256').update(payload(c)).update(c.signature).digest('hex')

export class AuditIntegrity {
  constructor(private exec: SqlExec) {}

  async head() {
    const r = (await this.exec(`SELECT seq, "eventHash" FROM "AuditLog" WHERE seq IS NOT NULL ORDER BY seq DESC LIMIT 1`, []))[0]
    const n = (await this.exec(`SELECT count(*)::int AS n FROM "AuditLog" WHERE seq IS NOT NULL`, []))[0].n as number
    return r ? { seq: Number(r.seq), hash: r.eventHash as string, count: n } : { seq: 0, hash: GENESIS, count: 0 }
  }

  async verifyChain(): Promise<ChainResult> {
    const unchained = (await this.exec(`SELECT count(*)::int AS n FROM "AuditLog" WHERE seq IS NULL`, []))[0].n as number
    if (unchained > 0) return { ok: false, badSeq: null, problem: `${unchained} event(s) were written outside the hash chain` }
    const bad = (await this.exec(`SELECT bad_seq, problem FROM audit_verify_chain()`, []))[0]
    if (bad) return { ok: false, badSeq: Number(bad.bad_seq), problem: bad.problem }
    const h = await this.head()
    return { ok: true, events: h.count, headSeq: h.seq, headHash: h.hash }
  }

  async createCheckpoint(signer: { privateKeyPem: string; publicKeyPem: string }, previous?: Checkpoint): Promise<Checkpoint> {
    const chain = await this.verifyChain()
    if (!chain.ok) throw new Error(`Refusing to checkpoint a broken chain: ${chain.problem}`)
    const body = {
      v: 1 as const, seq: chain.headSeq, eventHash: chain.headHash, count: chain.events, createdAt: new Date().toISOString(),
      prevCheckpointHash: previous ? checkpointHash(previous) : GENESIS, keyId: keyIdOf(signer.publicKeyPem),
    }
    return { ...body, signature: sign(null, payload(body), createPrivateKey(signer.privateKeyPem)).toString('base64') }
  }

  /** `trusted`: keyId -> public key PEM. Returns the first problem found, or ok. */
  async verifyCheckpoints(checkpoints: Checkpoint[], trusted: Record<string, string>): Promise<{ ok: true } | { ok: false; index: number; problem: string }> {
    let prev: Checkpoint | undefined
    for (let i = 0; i < checkpoints.length; i++) {
      const c = checkpoints[i]
      const fail = (problem: string) => ({ ok: false as const, index: i, problem })
      const pem = trusted[c.keyId]
      if (!pem) return fail(`signed by an untrusted or retired key (${c.keyId})`)
      const { signature, ...body } = c
      let sigOk = false
      try { sigOk = verify(null, payload(body), createPublicKey(pem), Buffer.from(signature, 'base64')) } catch { /* invalid */ }
      if (!sigOk) return fail('signature invalid')
      if (c.prevCheckpointHash !== (prev ? checkpointHash(prev) : GENESIS)) return fail('checkpoint sequence broken (missing, reordered or replaced checkpoint)')
      if (prev && (c.seq < prev.seq || c.count < prev.count)) return fail('checkpoint moved backwards')
      // The database must still contain exactly the history that was signed.
      const row = (await this.exec(`SELECT "eventHash" FROM "AuditLog" WHERE seq = $1`, [c.seq]))[0]
      if (!row) return fail(`event ${c.seq} no longer exists`)
      if (row.eventHash !== c.eventHash) return fail(`history up to event ${c.seq} was rewritten`)
      const n = (await this.exec(`SELECT count(*)::int AS n FROM "AuditLog" WHERE seq <= $1`, [c.seq]))[0].n as number
      if (n !== c.count) return fail(`${c.count - n} event(s) before ${c.seq} were deleted`)
      prev = c
    }
    return { ok: true }
  }
}

/**
 * Independent (non-SQL) reconstruction of the canonical string hashed by audit_event_hash(), so exports can be verified
 * offline. PostgreSQL's jsonb text uses ", " separators; ASCII and common Unicode match JSON.stringify. For exotic control
 * characters the SQL verifier (audit_verify_chain) is authoritative.
 */
export function canonicalAuditString(e: { seq: number | string; id: string; eventType: string; userId: string | null; mediaId: string | null; deviceId: string | null; sessionId: string | null; reason: string | null; ipAddress: string | null; timestamp: Date; previousEventHash: string }): string {
  const ts = e.timestamp.toISOString().replace('Z', '') // YYYY-MM-DDTHH:MM:SS.mmm
  const items: unknown[] = ['audit-v1', Number(e.seq), e.id, e.eventType, e.userId, e.mediaId, e.deviceId, e.sessionId, e.reason, e.ipAddress, `${ts}Z`, e.previousEventHash]
  return '[' + items.map((x) => JSON.stringify(x)).join(', ') + ']'
}
export const auditHashOf = (e: Parameters<typeof canonicalAuditString>[0]) => createHash('sha256').update(canonicalAuditString(e), 'utf8').digest('hex')
