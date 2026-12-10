-- End-to-end encrypted text messages: ciphertext + per-recipient key envelopes + sender signature.
ALTER TABLE "Message"
  ADD COLUMN "encryptionVersion" INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN "ciphertext" TEXT,
  ADD COLUMN "iv" TEXT,
  ADD COLUMN "senderKeyId" TEXT,
  ADD COLUMN "signature" TEXT,
  ADD COLUMN "signedAt" TIMESTAMP(3),
  ADD COLUMN "signedManifest" JSONB;
ALTER TABLE "Message" ADD CONSTRAINT "Message_secure_check"
  CHECK (("type" <> 'SECURE_TEXT') OR ("encryptionVersion" = 1 AND "ciphertext" IS NOT NULL AND "iv" IS NOT NULL AND "senderKeyId" IS NOT NULL AND "signature" IS NOT NULL AND "content" IS NULL) OR "isDeleted");
CREATE INDEX "Message_conversationId_createdAt_idx" ON "Message"("conversationId", "createdAt");

CREATE TABLE "MessageEnvelope" (
  "id" TEXT NOT NULL,
  "messageId" TEXT NOT NULL,
  "recipientId" TEXT NOT NULL,
  "recipientKeyId" TEXT NOT NULL,
  "envelopeVersion" INTEGER NOT NULL DEFAULT 1,
  "ephemeralPublicKey" TEXT NOT NULL,
  "salt" TEXT NOT NULL,
  "iv" TEXT NOT NULL,
  "wrappedKey" TEXT NOT NULL,
  CONSTRAINT "MessageEnvelope_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "MessageEnvelope_message_fkey" FOREIGN KEY ("messageId") REFERENCES "Message"("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE UNIQUE INDEX "MessageEnvelope_unique" ON "MessageEnvelope"("messageId", "recipientId", "recipientKeyId");
CREATE INDEX "MessageEnvelope_recipient_idx" ON "MessageEnvelope"("recipientId", "messageId");
