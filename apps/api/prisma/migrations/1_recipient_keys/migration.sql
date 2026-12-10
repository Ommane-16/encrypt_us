-- Additive migration: recipient public keys + per-recipient wrapped file keys.
-- Existing media rows keep encryptionVersion = 0 (LEGACY, server-held key) and continue to work unchanged.

-- AlterTable
ALTER TABLE "Media" ADD COLUMN "encryptionVersion" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN "ciphertextSize" BIGINT,
ADD COLUMN "chunkSize" INTEGER;

-- CreateTable
CREATE TABLE "UserPublicKey" (
    "id" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "version" INTEGER NOT NULL,
    "algorithm" TEXT NOT NULL DEFAULT 'ECDH-P256',
    "publicKey" TEXT NOT NULL,
    "fingerprint" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'ACTIVE',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "rotatedAt" TIMESTAMP(3),
    "revokedAt" TIMESTAMP(3),
    "revokedReason" TEXT,

    CONSTRAINT "UserPublicKey_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "UserPublicKey_status_check" CHECK ("status" IN ('ACTIVE', 'ROTATED', 'REVOKED')),
    CONSTRAINT "UserPublicKey_algorithm_check" CHECK ("algorithm" = 'ECDH-P256')
);

-- CreateTable
CREATE TABLE "MediaKeyEnvelope" (
    "id" TEXT NOT NULL,
    "mediaId" TEXT NOT NULL,
    "recipientId" TEXT NOT NULL,
    "recipientKeyId" TEXT NOT NULL,
    "envelopeVersion" INTEGER NOT NULL DEFAULT 1,
    "algorithm" TEXT NOT NULL,
    "ephemeralPublicKey" TEXT NOT NULL,
    "salt" TEXT NOT NULL,
    "iv" TEXT NOT NULL,
    "wrappedKey" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'ACTIVE',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "revokedAt" TIMESTAMP(3),

    CONSTRAINT "MediaKeyEnvelope_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "MediaKeyEnvelope_status_check" CHECK ("status" IN ('ACTIVE', 'REVOKED'))
);

-- CreateIndex
CREATE UNIQUE INDEX "UserPublicKey_userId_version_key" ON "UserPublicKey"("userId", "version");
CREATE UNIQUE INDEX "UserPublicKey_userId_fingerprint_key" ON "UserPublicKey"("userId", "fingerprint");
CREATE INDEX "UserPublicKey_userId_status_idx" ON "UserPublicKey"("userId", "status");
-- Enforces "at most one ACTIVE key per user" at the database level (Prisma cannot express partial indexes).
CREATE UNIQUE INDEX "UserPublicKey_one_active_per_user" ON "UserPublicKey"("userId") WHERE "status" = 'ACTIVE';

CREATE UNIQUE INDEX "MediaKeyEnvelope_mediaId_recipientId_recipientKeyId_key" ON "MediaKeyEnvelope"("mediaId", "recipientId", "recipientKeyId");
CREATE INDEX "MediaKeyEnvelope_mediaId_idx" ON "MediaKeyEnvelope"("mediaId");
CREATE INDEX "MediaKeyEnvelope_recipientId_status_idx" ON "MediaKeyEnvelope"("recipientId", "status");

-- AddForeignKey
ALTER TABLE "UserPublicKey" ADD CONSTRAINT "UserPublicKey_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "MediaKeyEnvelope" ADD CONSTRAINT "MediaKeyEnvelope_mediaId_fkey" FOREIGN KEY ("mediaId") REFERENCES "Media"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "MediaKeyEnvelope" ADD CONSTRAINT "MediaKeyEnvelope_recipientId_fkey" FOREIGN KEY ("recipientId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "MediaKeyEnvelope" ADD CONSTRAINT "MediaKeyEnvelope_recipientKeyId_fkey" FOREIGN KEY ("recipientKeyId") REFERENCES "UserPublicKey"("id") ON DELETE RESTRICT ON UPDATE CASCADE;
