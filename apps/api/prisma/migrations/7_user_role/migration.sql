-- Platform role. Only 'USER' and 'ADMIN'; ADMIN is granted out-of-band (CLI/SQL), never through the public API.
ALTER TABLE "User" ADD COLUMN "role" TEXT NOT NULL DEFAULT 'USER';
ALTER TABLE "User" ADD CONSTRAINT "User_role_check" CHECK ("role" IN ('USER','ADMIN'));
CREATE INDEX "User_role_idx" ON "User"("role") WHERE "role" = 'ADMIN';
