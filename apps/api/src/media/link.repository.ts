/**
 * All secure-link state transitions are SINGLE SQL STATEMENTS executed atomically by PostgreSQL:
 *  - conditional UPDATEs re-check their WHERE clause under the row lock (READ COMMITTED), so concurrent requests
 *    cannot exceed view limits or bypass the lockout;
 *  - the audit row is inserted by the same statement (CTE), so state change and audit record commit or roll back together;
 *  - failures are recorded by a statement that is NOT followed by a rollback (no surrounding transaction throws).
 * No in-memory locks. Time comparisons use the database clock.
 */
export type SqlExec = (sql: string, params: any[]) => Promise<any[]>

export const MAX_FAILED_ATTEMPTS = 5

export interface LinkRow {
  id: string; token: string; status: string; mediaId: string | null; senderId: string
  expired: boolean; maxViews: number | null; viewCount: number; passphraseHash: string | null
  linkEnvelope: { iv: string; wrapped: string } | null
  sender: { id: string; name: string; username: string }
}

export class LinkRepository {
  constructor(private exec: SqlExec) {}

  async create(p: { senderId: string; mediaId: string; token: string; expiresAt: Date; maxViews: number | null; passphraseHash: string | null; linkEnvelope: object | null }) {
    const rows = await this.exec(
      `WITH ins AS (
         INSERT INTO "Invitation"(id, "senderId", "mediaId", type, token, status, "expiresAt", "maxViews", "passphraseHash", "linkEnvelope")
         VALUES (gen_random_uuid()::text, $1, $2, 'SECURE_LINK', $3, 'PENDING', $4, $5, $6, $7::jsonb)
         RETURNING id, token, "expiresAt", "mediaId", "senderId"),
       aud AS (
         INSERT INTO "AuditLog"(id, "eventType", "userId", "mediaId", reason)
         SELECT gen_random_uuid()::text, 'LINK_CREATED', "senderId", "mediaId", 'Created secure access link' FROM ins RETURNING 1)
       SELECT token, "expiresAt" FROM ins`,
      [p.senderId, p.mediaId, p.token, p.expiresAt, p.maxViews, p.passphraseHash, p.linkEnvelope ? JSON.stringify(p.linkEnvelope) : null],
    )
    return rows[0] as { token: string; expiresAt: Date }
  }

  async findByToken(token: string): Promise<LinkRow | null> {
    const rows = await this.exec(
      `SELECT i.id, i.token, i.status, i."mediaId", i."senderId", (i."expiresAt" <= now()) AS expired,
              i."maxViews", i."viewCount", i."passphraseHash", i."linkEnvelope",
              u.id AS sender_id, u.name AS sender_name, u.username AS sender_username
         FROM "Invitation" i JOIN "User" u ON u.id = i."senderId"
        WHERE i.token = $1 AND i.type = 'SECURE_LINK'`,
      [token],
    )
    const r = rows[0]
    if (!r) return null
    return { ...r, viewCount: Number(r.viewCount), maxViews: r.maxViews === null ? null : Number(r.maxViews),
      sender: { id: r.sender_id, name: r.sender_name, username: r.sender_username } }
  }

  /** Persisted failure. The 5th failure revokes the link permanently. Returns null if the link is no longer PENDING. */
  async recordFailedAttempt(linkId: string, ip?: string) {
    const rows = await this.exec(
      `WITH upd AS (
         UPDATE "Invitation"
            SET "failedAttempts" = "failedAttempts" + 1,
                status = CASE WHEN "failedAttempts" + 1 >= $2 THEN 'REVOKED' ELSE status END,
                "revokedAt" = CASE WHEN "failedAttempts" + 1 >= $2 THEN now() ELSE "revokedAt" END
          WHERE id = $1 AND status = 'PENDING'
        RETURNING id, "mediaId", "failedAttempts", status),
       aud AS (
         INSERT INTO "AuditLog"(id, "eventType", "mediaId", reason, "ipAddress")
         SELECT gen_random_uuid()::text,
                CASE WHEN status = 'REVOKED' THEN 'SECURITY_VIOLATION' ELSE 'LINK_ACCESS_FAILED' END,
                "mediaId",
                CASE WHEN status = 'REVOKED' THEN 'Too many failed passphrase attempts (' || $2 || '). Link permanently revoked.'
                     ELSE 'Incorrect passphrase attempt (' || "failedAttempts" || '/' || $2 || ')' END,
                $3
           FROM upd RETURNING 1)
       SELECT "failedAttempts", status FROM upd`,
      [linkId, MAX_FAILED_ATTEMPTS, ip ?? null],
    )
    return rows[0] ? { failedAttempts: Number(rows[0].failedAttempts), status: rows[0].status as string } : null
  }

  /**
   * Consumes exactly one view iff the link is PENDING, unexpired and below its limit - atomically.
   * Returns null when the link may not be used (any reason). Never consumes on failure.
   */
  async consumeView(linkId: string, ip?: string) {
    const rows = await this.exec(
      `WITH upd AS (
         UPDATE "Invitation"
            SET "viewCount" = "viewCount" + 1, "lastAccessAt" = now(),
                status = CASE WHEN "maxViews" IS NOT NULL AND "viewCount" + 1 >= "maxViews" THEN 'ACCEPTED' ELSE status END
          WHERE id = $1 AND status = 'PENDING' AND "expiresAt" > now()
            AND ("maxViews" IS NULL OR "viewCount" < "maxViews")
        RETURNING id, "mediaId", "viewCount", "maxViews", status),
       aud AS (
         INSERT INTO "AuditLog"(id, "eventType", "mediaId", reason, "ipAddress")
         SELECT gen_random_uuid()::text, 'LINK_ACCESSED', "mediaId", 'Accessed via secure link (view ' || "viewCount" || ')', $2 FROM upd RETURNING 1)
       SELECT "viewCount", "maxViews", status FROM upd`,
      [linkId, ip ?? null],
    )
    return rows[0] ? { viewCount: Number(rows[0].viewCount), status: rows[0].status as string } : null
  }

  async revoke(token: string, ownerId: string) {
    const rows = await this.exec(
      `WITH upd AS (
         UPDATE "Invitation" SET status = 'REVOKED', "revokedAt" = now()
          WHERE token = $1 AND "senderId" = $2 AND type = 'SECURE_LINK' AND status = 'PENDING'
        RETURNING id, "mediaId", "senderId"),
       aud AS (INSERT INTO "AuditLog"(id, "eventType", "userId", "mediaId", reason)
               SELECT gen_random_uuid()::text, 'LINK_REVOKED', "senderId", "mediaId", 'Link revoked by owner' FROM upd RETURNING 1)
       SELECT id FROM upd`,
      [token, ownerId],
    )
    return rows.length === 1
  }
}
