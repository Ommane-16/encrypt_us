-- Tamper-evident audit log: gap-free sequence + SHA-256 hash chain computed INSIDE the database by a trigger (so every
-- writer - Prisma, raw SQL, the link CTEs - is chained), append-only enforcement, and a SQL verifier.
-- Limits (documented in docs/AUDIT_INTEGRITY.md): a DB superuser can disable triggers and rewrite the whole chain; detecting
-- that requires the externally stored, signed checkpoints (src/audit/audit-integrity.ts). Pre-existing rows are chained from
-- this migration onward: their integrity BEFORE the migration cannot be proven.

ALTER TABLE "AuditLog" ADD COLUMN "seq" BIGINT;

-- Canonical, versioned serialisation: jsonb array text (deterministic key-less layout) with UTC millisecond timestamps.
CREATE FUNCTION audit_event_hash(p_seq bigint, p_id text, p_event text, p_user text, p_media text, p_device text,
                                 p_session text, p_reason text, p_ip text, p_ts timestamp, p_prev text)
RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT encode(sha256(convert_to(
    jsonb_build_array('audit-v1', p_seq, p_id, p_event, p_user, p_media, p_device, p_session, p_reason, p_ip,
                      to_char(p_ts, 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'), p_prev)::text, 'UTF8')), 'hex')
$$;

-- Backfill existing history in (timestamp, id) order (triggers are created AFTER this block).
DO $$
DECLARE r record; prev text := repeat('0', 64); n bigint := 0; h text;
BEGIN
  FOR r IN SELECT * FROM "AuditLog" ORDER BY "timestamp", id LOOP
    n := n + 1;
    h := audit_event_hash(n, r.id, r."eventType", r."userId", r."mediaId", r."deviceId", r."sessionId", r.reason, r."ipAddress", r."timestamp", prev);
    UPDATE "AuditLog" SET seq = n, "previousEventHash" = prev, "eventHash" = h WHERE id = r.id;
    prev := h;
  END LOOP;
END $$;

CREATE UNIQUE INDEX "AuditLog_seq_key" ON "AuditLog"("seq");

CREATE FUNCTION audit_chain_insert() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE prev_hash text; prev_seq bigint;
BEGIN
  -- One writer at a time extends the chain; the lock is released at transaction end (keep audit writes at the END of a transaction).
  PERFORM pg_advisory_xact_lock(727001);
  SELECT "eventHash", seq INTO prev_hash, prev_seq FROM "AuditLog" WHERE seq IS NOT NULL ORDER BY seq DESC LIMIT 1;
  NEW.seq := COALESCE(prev_seq, 0) + 1;
  NEW."previousEventHash" := COALESCE(prev_hash, repeat('0', 64));   -- explicit genesis
  NEW."eventHash" := audit_event_hash(NEW.seq, NEW.id, NEW."eventType", NEW."userId", NEW."mediaId", NEW."deviceId",
                                      NEW."sessionId", NEW.reason, NEW."ipAddress", NEW."timestamp", NEW."previousEventHash");
  RETURN NEW;
END $$;
CREATE TRIGGER audit_chain_insert BEFORE INSERT ON "AuditLog" FOR EACH ROW EXECUTE FUNCTION audit_chain_insert();

CREATE FUNCTION audit_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'AuditLog is append-only' USING ERRCODE = '42501'; END $$;
CREATE TRIGGER audit_no_update   BEFORE UPDATE   ON "AuditLog" FOR EACH ROW       EXECUTE FUNCTION audit_immutable();
CREATE TRIGGER audit_no_delete   BEFORE DELETE   ON "AuditLog" FOR EACH ROW       EXECUTE FUNCTION audit_immutable();
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON "AuditLog" FOR EACH STATEMENT EXECUTE FUNCTION audit_immutable();

-- First problem in the chain, or no rows. Detects: missing/reordered events, broken links, modified content.
CREATE FUNCTION audit_verify_chain() RETURNS TABLE(bad_seq bigint, problem text) LANGUAGE sql STABLE AS $$
  WITH r AS (
    SELECT a.*, lag(a."eventHash") OVER w AS ph, lag(a.seq) OVER w AS ps
      FROM "AuditLog" a WHERE a.seq IS NOT NULL WINDOW w AS (ORDER BY a.seq)
  ), c AS (
    SELECT r.seq AS s, CASE
      WHEN r.ps IS NULL AND r.seq <> 1 THEN 'events missing before this one'
      WHEN r.ps IS NOT NULL AND r.seq <> r.ps + 1 THEN 'gap: events missing or reordered'
      WHEN r."previousEventHash" IS DISTINCT FROM COALESCE(r.ph, repeat('0', 64)) THEN 'broken link to previous event'
      WHEN r."eventHash" IS DISTINCT FROM audit_event_hash(r.seq, r.id, r."eventType", r."userId", r."mediaId", r."deviceId",
             r."sessionId", r.reason, r."ipAddress", r."timestamp", r."previousEventHash") THEN 'event content modified'
    END AS p FROM r)
  SELECT s, p FROM c WHERE p IS NOT NULL ORDER BY s LIMIT 1
$$;
