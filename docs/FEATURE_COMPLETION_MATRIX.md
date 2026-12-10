# Feature completion matrix (V9)

Legend: **V** verified by tests executed in the last session · **P** partial (gap stated) · **N** not implemented · **U** implemented but **unverified** (could not be exercised here).
"Real stack" = real NestJS app over TCP + real PostgreSQL (+ Redis for WebSocket tests) + real client code, separate users. **No real-browser (Playwright/Chromium) test has been run.**

| Area | Feature | Status | Evidence / gap |
|---|---|---|---|
| Transfer | Chunked, resumable, client-side-encrypted upload and ranged, verified download | **V** | `transfer.integration.pg.spec` (14), 192 MiB at +7 MiB RSS (Node) |
| Transfer | Durable state, multi-instance, quotas, expiry cleanup, concurrency | **V** | advisory lock, claim UPDATE, 2-instance test |
| Transfer | Real-browser memory, large-file browser run | **N** | no Chromium available |
| Transfer | S3-compatible object storage | **N** | `BlobStore` interface only; `LocalBlobStore` (shared volume needed to scale out) |
| Crypto | AES-GCM chunking, manifest v2, envelopes, recovery backup, message crypto | **V** | crypto 78, workflow 34, protocol cross-checks |
| Keys | Safety numbers + pinning (TOFU) + change blocking | **V** (mechanism) | users must compare out of band |
| Keys | **Key transparency integrated** (persistence, server log, client proof verification) | **N** | primitives only (`transparency.ts`, KEY_TRANSPARENCY.md) |
| Sharing | Secure links (expiry, views, passphrase, revoke, download token) | **V** | `links.integration.pg.spec` (6) |
| Sharing | QR, access approval, recipient-restricted links | **P/N** | QR exists in UI (unverified in browser); approval/recipient restriction not built |
| Auth | Register, login, httpOnly cookie sessions, CSRF+Origin, logout, logout-all, session list/revoke, change password | **V** | e2e 24, PG suites |
| Auth | **Email verification**, **password reset** (single-use hashed tokens, revokes sessions, never touches E2EE keys) | **V** | `account-security.integration.pg.spec` (6) |
| Auth | **TOTP MFA** (RFC 6238, encrypted secret, replay protection, recovery codes, lockout, no cookie before 2nd factor) | **V** | same spec |
| Auth | SMTP delivery | **U** | nodemailer wired; tests use the in-memory outbox; no mail server |
| Auth | **Passkeys / WebAuthn** | **N** | not implemented |
| Messaging | **E2EE text messages** (per-message key, per-recipient envelopes, signed manifest, verify-before-decrypt) | **V** | `messages.integration.pg.spec` (10) incl. malicious-server tamper cases |
| Messaging | Groups, history, unread/read, client-side search, delete, reconnect sync | **V** | same + realtime spec |
| Messaging | Forward secrecy, signed group roster, edit/reactions | **N** | documented limits (MESSAGING.md) |
| Realtime | Authenticated WebSocket, Origin check, per-delivery authz, revocation close, presence, rate limit, Redis fan-out | **V** | `realtime.integration.pg.spec` (7) |
| Orgs | Create/profile/settings, invitations (verified email), roles, org conversations, external collaborators, activity feed | **V** | `organizations.integration.pg.spec` (9) |
| Orgs | **Tenant isolation** (every route 404 to non-members; resources scoped by org id) | **V** | same spec, 12 routes + cross-tenant id swaps |
| Orgs | Classifications enforced (upload policy, external recipients, link rules, org caps) | **V** | same spec; label is not inside the signed manifest (THREAT_MODEL) |
| Orgs | Org file sharing in org conversations | **V** | same spec (E2EE files through the real transfer path) |
| Admin | Admin API (overview, users, suspend/reactivate, revoke sessions, orgs, security events, audit + chain verify, health, read-only config) | **V** | `admin.integration.pg.spec` (9); backend role check every request; no private data returned |
| Admin | **Admin UI** (login+MFA, overview, users, orgs, security events, audit + verify, system) | **U** | builds/typechecks/lints; every endpoint it calls is tested; **never run in a browser** |
| Admin | Editable configuration/policy | **N** | configuration is read-only (environment-driven) |
| Audit | Hash-chained append-only log, concurrency-safe, verify; org/admin/auth events included | **V** | `audit-integrity.pg.spec`; database-level tamper evidence only (not externally anchored here) |
| Web UI | Messenger (E2EE send/decrypt, search, status), secure send (progress/cancel/resume), viewers, link viewer | **U** | typecheck + production build only |
| Web UI | Email verification page, forgot/reset password, MFA step at login, Account-security modal (MFA setup/disable/recovery codes), Organizations modal (create, members, roles, invitations, org conversations, policy, activity) | **U** | typecheck + production build only; **never run in a browser** |
| Ops | Compose (dev/prod), Dockerfiles for workspaces, nginx (WS, 4 MiB body, admin at /admin/), `.env.example`, CI, backup/restore of transfer volume | **U** | YAML parses; **Docker images never built; CI never run; backup drill not re-run** |
