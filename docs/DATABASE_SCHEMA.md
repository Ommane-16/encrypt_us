# Database schema (PostgreSQL 16, Prisma; migrations in `apps/api/prisma/migrations`)

| Migration | Adds |
|---|---|
| `0_init` | users, conversations, messages, media, policies, recipients, viewing sessions, invitations, audit log, devices, notifications |
| `1_recipient_keys` | `UserPublicKey` (one ACTIVE key/user via partial unique index; status/format CHECKs), `MediaKeyEnvelope` (unique media+recipient+key; FK cascade/restrict), `Media.encryptionVersion/ciphertextSize/chunkSize` |
| `2_link_state_hardening` | link state as columns (`maxViews, viewCount, failedAttempts, passphraseHash, linkEnvelope, revokedAt`) + CHECK constraints; backfill; **revokes links that used SHA-256 passphrases** |
| `3_sessions_and_login_protection` | `Session` (csrfToken, idle/absolute expiry, revocation), `User.failedLogins/lockedUntil/passwordChangedAt` |
| `4_sender_auth_and_key_backup` | `UserPublicKey.signingPublicKey/keyFormat`, `Media.senderKeyId/senderSignature/signedManifest`, `KeyBackup` |
| `5_audit_hash_chain` | `AuditLog.seq`, chain/immutability triggers, `audit_event_hash()`, `audit_verify_chain()` |

**Verification [T]**: migrations 0–5 apply cleanly to an empty database; migration 2 and 5 were tested on pre-populated databases (backfill, legacy revocation, chain from genesis); constraints, cascade/restrict behaviour and the audit triggers are exercised on real PostgreSQL (`npm run test:pg`). **Not verified**: execution through Prisma Client against PostgreSQL (engine download is blocked in the build sandbox); migrations 3–4 on pre-populated data; online (zero-downtime) migration behaviour.
**Rollback**: all migrations are additive. Roll back the application first (older code ignores new columns), restore from backup for data. Migration 2 irreversibly revokes SHA-256-protected links; migration 5 cannot be undone without dropping the audit triggers (superuser).
**Deletion semantics**: media → envelopes/recipients/sessions cascade; user → keys/sessions/backups cascade, but audit rows block hard user deletion (RESTRICT) by design.
