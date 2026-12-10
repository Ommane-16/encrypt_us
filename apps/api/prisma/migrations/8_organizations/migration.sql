-- Organizations: roles, settings, invitations, media classification.
ALTER TABLE "Organization"
  ADD COLUMN "description" TEXT,
  ADD COLUMN "createdById" TEXT,
  ADD COLUMN "defaultClassification" TEXT NOT NULL DEFAULT 'INTERNAL',
  ADD COLUMN "allowExternalSharing" BOOLEAN NOT NULL DEFAULT true,
  ADD COLUMN "maxLinkExpiryHours" INTEGER,
  ADD COLUMN "requirePassphraseForLinks" BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE "Organization" ADD CONSTRAINT "Organization_classification_check"
  CHECK ("defaultClassification" IN ('PUBLIC','INTERNAL','CONFIDENTIAL','HIGHLY_CONFIDENTIAL','RESTRICTED'));
ALTER TABLE "Organization" ADD CONSTRAINT "Organization_maxLinkExpiry_check" CHECK ("maxLinkExpiryHours" IS NULL OR "maxLinkExpiryHours" BETWEEN 1 AND 8760);

UPDATE "OrganizationMember" SET "role" = 'MEMBER' WHERE "role" NOT IN ('OWNER','ADMIN','MANAGER','MEMBER','EXTERNAL');
ALTER TABLE "OrganizationMember" ADD CONSTRAINT "OrganizationMember_role_check" CHECK ("role" IN ('OWNER','ADMIN','MANAGER','MEMBER','EXTERNAL'));
CREATE INDEX "OrganizationMember_organizationId_idx" ON "OrganizationMember"("organizationId");

CREATE TABLE "OrganizationInvitation" (
  "id" TEXT NOT NULL,
  "organizationId" TEXT NOT NULL,
  "email" TEXT NOT NULL,
  "role" TEXT NOT NULL,
  "status" TEXT NOT NULL DEFAULT 'PENDING',
  "invitedById" TEXT NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "expiresAt" TIMESTAMP(3) NOT NULL,
  "respondedAt" TIMESTAMP(3),
  CONSTRAINT "OrganizationInvitation_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "OrganizationInvitation_status_check" CHECK ("status" IN ('PENDING','ACCEPTED','REJECTED','REVOKED')),
  CONSTRAINT "OrganizationInvitation_role_check" CHECK ("role" IN ('ADMIN','MANAGER','MEMBER','EXTERNAL')),
  CONSTRAINT "OrganizationInvitation_org_fkey" FOREIGN KEY ("organizationId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE UNIQUE INDEX "OrganizationInvitation_one_pending" ON "OrganizationInvitation"("organizationId", "email") WHERE "status" = 'PENDING';
CREATE INDEX "OrganizationInvitation_email_idx" ON "OrganizationInvitation"("email");

ALTER TABLE "Media" ADD COLUMN "classification" TEXT;
ALTER TABLE "Media" ADD CONSTRAINT "Media_classification_check"
  CHECK ("classification" IS NULL OR "classification" IN ('PUBLIC','INTERNAL','CONFIDENTIAL','HIGHLY_CONFIDENTIAL','RESTRICTED'));
