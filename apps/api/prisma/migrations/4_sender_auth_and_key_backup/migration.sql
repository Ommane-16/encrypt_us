-- Key bundles (ECDH key + separate ECDSA signing key), signed media manifests (sender authentication), encrypted key backups.
-- Additive. Existing keys stay keyFormat = 1 (ECDH only): they can still DECRYPT old media but cannot send new media until
-- the user rotates to a format-2 key (the API refuses unsigned uploads: no silent downgrade).

ALTER TABLE "UserPublicKey"
  ADD COLUMN "signingPublicKey" TEXT,
  ADD COLUMN "keyFormat" INTEGER NOT NULL DEFAULT 1,
  ADD CONSTRAINT "UserPublicKey_format_check" CHECK ("keyFormat" IN (1, 2)),
  ADD CONSTRAINT "UserPublicKey_signing_required_check" CHECK ("keyFormat" = 1 OR "signingPublicKey" IS NOT NULL);

ALTER TABLE "Media"
  ADD COLUMN "senderKeyId" TEXT,
  ADD COLUMN "senderSignature" TEXT,
  ADD COLUMN "signedManifest" JSONB;
ALTER TABLE "Media" ADD CONSTRAINT "Media_senderKeyId_fkey" FOREIGN KEY ("senderKeyId") REFERENCES "UserPublicKey"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- One current encrypted backup per user. The server stores only an opaque blob (Argon2id + AES-256-GCM, produced in the browser).
CREATE TABLE "KeyBackup" (
    "userId" TEXT NOT NULL,
    "keyId" TEXT NOT NULL,
    "blob" JSONB NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "KeyBackup_pkey" PRIMARY KEY ("userId")
);
ALTER TABLE "KeyBackup" ADD CONSTRAINT "KeyBackup_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
