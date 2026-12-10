-- CreateTable
CREATE TABLE "UploadSession" (
    "id" TEXT NOT NULL,
    "ownerId" TEXT NOT NULL,
    "plaintextSize" BIGINT NOT NULL,
    "ciphertextSize" BIGINT NOT NULL,
    "partCount" INTEGER NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'OPEN',
    "partsRoot" TEXT,
    "storageKey" TEXT,
    "mediaId" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "completedAt" TIMESTAMP(3),
    CONSTRAINT "UploadSession_pkey" PRIMARY KEY ("id"),
    CONSTRAINT "UploadSession_status_check" CHECK ("status" IN ('OPEN','ASSEMBLING','COMPLETE','ATTACHED','ABORTED'))
);

CREATE TABLE "UploadPart" (
    "uploadId" TEXT NOT NULL,
    "partIndex" INTEGER NOT NULL,
    "sha256" TEXT NOT NULL,
    "size" INTEGER NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "UploadPart_pkey" PRIMARY KEY ("uploadId","partIndex")
);

CREATE UNIQUE INDEX "UploadSession_mediaId_key" ON "UploadSession"("mediaId");
CREATE INDEX "UploadSession_ownerId_status_idx" ON "UploadSession"("ownerId", "status");
CREATE INDEX "UploadSession_expiresAt_idx" ON "UploadSession"("expiresAt");

ALTER TABLE "UploadPart" ADD CONSTRAINT "UploadPart_uploadId_fkey" FOREIGN KEY ("uploadId") REFERENCES "UploadSession"("id") ON DELETE CASCADE ON UPDATE CASCADE;
