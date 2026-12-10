-- Link state moves from a JSON blob in "message" (read-modify-write, racy) to real columns that are updated with
-- single-statement atomic UPDATEs. Additive: "message" is left untouched so the change can be rolled back by ignoring the columns.

ALTER TABLE "Invitation"
  ADD COLUMN "maxViews" INTEGER,
  ADD COLUMN "viewCount" INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN "failedAttempts" INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN "passphraseHash" TEXT,
  ADD COLUMN "linkEnvelope" JSONB,
  ADD COLUMN "revokedAt" TIMESTAMP(3),
  ADD COLUMN "lastAccessAt" TIMESTAMP(3);

-- Backfill existing secure links (their "message" is always JSON written by createAccessLink).
UPDATE "Invitation" SET
  "maxViews"       = NULLIF(("message"::jsonb ->> 'maxViews'), '')::INTEGER,
  "viewCount"      = COALESCE(NULLIF(("message"::jsonb ->> 'accessCount'), '')::INTEGER, 0),
  "failedAttempts" = COALESCE(NULLIF(("message"::jsonb ->> 'failedAttempts'), '')::INTEGER, 0),
  "linkEnvelope"   = ("message"::jsonb -> 'linkEnvelope'),
  "passphraseHash" = NULLIF(("message"::jsonb ->> 'passphraseHash'), '')
WHERE "type" = 'SECURE_LINK' AND "message" IS NOT NULL AND "message" LIKE '{%';

-- SECURITY: pre-existing passphrases were stored as unsalted SHA-256 (offline-crackable). They cannot be converted
-- (the plaintext is unknown), so such links are revoked rather than kept on a weak scheme. Owners must issue new links.
UPDATE "Invitation" SET "status" = 'REVOKED', "revokedAt" = now(), "passphraseHash" = NULL
WHERE "type" = 'SECURE_LINK' AND "passphraseHash" IS NOT NULL AND "status" = 'PENDING';
UPDATE "Invitation" SET "passphraseHash" = NULL WHERE "type" = 'SECURE_LINK' AND "passphraseHash" IS NOT NULL;

ALTER TABLE "Invitation"
  ADD CONSTRAINT "Invitation_viewCount_check" CHECK ("viewCount" >= 0),
  ADD CONSTRAINT "Invitation_failedAttempts_check" CHECK ("failedAttempts" >= 0),
  ADD CONSTRAINT "Invitation_maxViews_check" CHECK ("maxViews" IS NULL OR "maxViews" >= 1),
  ADD CONSTRAINT "Invitation_status_check" CHECK ("status" IN ('PENDING', 'ACCEPTED', 'REVOKED', 'EXPIRED'));
