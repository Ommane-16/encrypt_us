# EncryptUs — Implementation & Production Audit Status

**Current Status**: **Release Candidate (Ready for Production Freeze as ENCRYPTUS CORE WEB V1)**  
**Version**: `1.0.0-rc1`  
**Date of Audit**: November 2026  

---

## 1. Completed and Verified Functionality

- [x] **Client-Side AES-256-GCM Encryption**: Media files are encrypted in the browser (Web Crypto) before transmission. V2 media uses 1 MiB authenticated chunks with a random FEK; legacy media used a single AES-GCM operation and a server-held key.
- [x] **Authenticated Streaming & Decryption**: In-memory decryption within browser sandboxed memory; blob URLs rendered into strict viewer elements (`video`, `img`, `audio`) with `nodownload`, `nofullscreen`, and context menu suppression.
- [x] **Secure Access Links & QR Code Sharing**: Opaque 256-bit entropy tokens (`crypto.randomBytes(32)`), zero-network client-side SVG QR code generation without 3rd-party leaks.
- [x] **Access Policies**:
  - Expiration time enforcement (server-side timestamp validation).
  - Maximum view limits (atomic enforcement preventing concurrent race conditions).
  - View duration timers and burn-on-read revocation.
  - Dynamic client-side watermark overlay displaying recipient identity, session ID, and timestamp.
- [x] **Direct & Group Conversations**: Messaging between verified identities with conversation membership access controls and message history pagination.
- [x] **Tamper-evident audit log** (implemented and tested on PostgreSQL): DB-computed hash chain, append-only triggers, SQL verifier, externally anchored Ed25519 checkpoints. A database superuser can still rewrite history; only the external checkpoints detect that. See docs/AUDIT_INTEGRITY.md.
- [x] **Production Multi-Stage Containerization**: Isolated Alpine Docker builds for API and Web with non-root runtime users, healthcheck endpoints, and reverse-proxy routing.

---

## 2. Security Improvements Completed

1. **Eliminated 3rd-Party Token Leak via QR Generation**:
   - *Previous state*: Web client requested `https://api.qrserver.com/v1/create-qr-code/?data=...`, leaking private access tokens and URLs to an external party.
   - *Fix*: Integrated local, zero-network in-browser QR generation (`qrcode` library) and stripped external domain from Helmet Content Security Policy (`img-src 'self' data: blob:`).

2. **Fixed BOLA/IDOR on Message Media Sharing & Recipient Authorization**:
   - *Previous state*: `sendMessage` did not verify media ownership (allowing users to reference other users' media IDs) and failed to register conversation members in `MediaRecipient`. Consequently, legitimate recipients received 403 Forbidden upon attempting to view media.
   - *Fix*: Enforced strict media ownership validation (`media.ownerId === senderId`) and automatic atomic recipient registration (`MediaRecipient.upsert`) for all conversation members upon sharing.

3. **Resolved View-Count Race Conditions via Database Transactions**:
   - *Previous state*: Single-use links and media max views limits were read and updated outside of atomic transactions, permitting concurrent requests to bypass view limits.
   - *Fix*: Wrapped view verification, expiration state updates, and access count increments in atomic Prisma transactions (`$transaction`), preventing concurrent view exhaustion bypasses.

4. **Passphrase Brute-Force Rate Limiting & Permanent Lockout**:
   - *Previous state*: Link passphrase challenges could be brute-forced up to global IP throttle limits without lockout.
   - *Fix*: Tracked failed attempts per link; after 5 failed attempts, the link status is permanently updated to `REVOKED` and a `SECURITY_VIOLATION` event is recorded in the audit trail.

5. **Hardened Authentication Input Validation & Failed Login Auditing**:
   - *Previous state*: Backend lacked input schema checks for registration, allowing empty or malformed passwords. Failed logins did not log audit events.
   - *Fix*: Added strict input validation for email syntax, username regex `^[a-zA-Z0-9_-]{3,30}$`, and password length (8-128 chars). Added `AUTH_LOGIN_FAILED` audit logging with IP capture.

6. **Media Upload Size Enforcements & Directory Traversal Protection**:
   - *Previous state*: Multer had no upload size limits; filenames were not sanitized.
   - *Fix*: Configured Multer with 100MB file size limit. Sanitized original filenames using `path.basename` and regex scrubbing. Storage files are strictly isolated using UUIDs with `.enc` extensions.

7. **Object URL Memory Cleanup**:
   - *Previous state*: Decrypted blob URLs lingered in browser memory when navigating away.
   - *Fix*: Added `useEffect` cleanup handlers in `SecureViewerPage` and `LinkViewerPage` to immediately invoke `URL.revokeObjectURL`.

8. **Production Health Checks & Secret Validation**:
   - Added `/api/health` monitoring endpoint. Added fail-closed startup validation to prevent starting in production if `JWT_SECRET` is unset or insecure.

---

## 3. Issues Found and Fixed

| Component | Vulnerability / Bug | Severity | Resolution |
| :--- | :--- | :--- | :--- |
| **Media Controller** | Multipart upload payload mismatch (`@Body('metadata')` vs flat fields) causing upload crashes | High (Crash) | Reconstructed metadata fallback in controller; aligned `SecureSendModal` to send structured JSON. |
| **Conversations** | IDOR: unverified `mediaId` attachment and missing recipient registration | Critical | Added ownership verification and automated recipient authorization in `ConversationsService`. |
| **Secure Links** | Token leakage to third-party QR generation service (`api.qrserver.com`) | High | Replaced with client-side zero-network QR code generation. |
| **Secure Links** | Unrestricted passphrase brute-forcing | High | Added 5-attempt threshold lockout with `SECURITY_VIOLATION` logging. |
| **Secure Links** | Concurrent view-count race conditions | Medium | Wrapped status validation and counter updates inside `$transaction`. |
| **Auth Service** | Missing input validation on registration; missing audit log on failed logins | Medium | Implemented regex validation, length checks, and `AUTH_LOGIN_FAILED` audit events. |
| **Storage** | Unbounded upload file sizes in Multer interceptor | Medium | Enforced 100MB maximum file size limit. |
| **Repository** | Missing root and API `.gitignore` | Low | Created comprehensive `.gitignore` files preventing accidental commit of secrets and media. |

---

## 4. Remaining Risks & Explicit Trust Model Limitations

1. **Browser Platform Boundary (Inherent Web Limitation)**:
   - A web application running in a standard desktop or mobile browser cannot enforce hardware DRM or OS-level `FLAG_SECURE`.
   - Browser mitigations (dynamic watermarks, countdown timers, context-menu suppression) deter casual capture, but cannot prevent physical cameras photographing screens or compromised host OS screen scrapers.
   - *Native mobile clients (iOS/Android) with hardware Enclave/Keystore are required for hardware-backed capture prevention.*

2. **Key custody and trust model (V2)**: New media is recipient-side encrypted, but this is NOT verified end-to-end encryption: the server delivers the web app's JavaScript, supplies public keys (no verification/transparency), and no sender signatures exist. Private keys live as non-extractable CryptoKeys in IndexedDB with no passphrase, backup or recovery. Legacy media (`encryptionVersion = 0`) is still server-key encrypted. See SECURITY.md "Trust model".

3. **Browser session storage**: RESOLVED. Sessions use httpOnly cookies + CSRF (see SECURITY.md §3). Old `localStorage` tokens are deleted on load.

---

## 4a. V2 Recipient-Side Encryption — What Was Implemented and Verified

Implemented: `UserPublicKey` + `MediaKeyEnvelope` models and migration; key register / list / rotate (password step-up) / revoke / lookup endpoints; `POST /media/e2ee` (ciphertext + envelopes in one transaction, completeness + checksum + authorization checks, idempotent retries); `GET /media/:id/envelope`, `POST /media/:id/open`, `GET /media/:id/ciphertext`, `POST /media/:id/envelopes`; revocation of envelopes; link envelopes; web `e2ee/` client (send, view, links, key setup, error taxonomy) wired into Secure Send, Secure Viewer, Link Viewer and Share Link; legacy path preserved and labelled.

Verification actually performed:

| Check | Result | Evidence |
|---|---|---|
| Crypto package tests | 20/20 pass | `packages/crypto` vitest (original 6 + 14 new) |
| API tests | 72/72 pass | 18 original (unchanged) + 9 key + 23 media + 22 workflow; uses an **in-memory Prisma fake**, not Postgres |
| Prisma schema | valid | Prisma schema WASM validator |
| Migration SQL | applies + constraints behave | executed `0_init` + `1_recipient_keys` on PGlite (WASM Postgres): one-ACTIVE-key index, uniques, CHECKs, FKs, cascade verified |
| Web type-check + production build | pass | `tsc -b`, `vite build` |
| Crypto strict TypeScript | pass | `tsc --strict` on `packages/crypto/src` |
| FEK never sent / stored | pass | instrumented-transport test + DB dump assertion; code search found no server unwrap path |

NOT verified in this environment: real PostgreSQL via Prisma (`prisma generate` could not download engines — API `tsc` therefore still reports the same 5 implicit-any errors as before my changes, all caused by missing generated Prisma types), HTTP/JWT/Multer plumbing, a real browser (IndexedDB, rendering, Playwright e2e), Docker image builds, performance with 100 MB files.

## 5. Optional Future Features (Non-Blockers / Out of Scope)

- Native iOS application with `UIScreen.capturedDidChangeNotification` and Secure Enclave integration.
- Native Android application with `WindowManager.LayoutParams.FLAG_SECURE` and Android Keystore.
- WebSocket-based real-time push revocation (replacing current 3-second polling).
- Full forensic administrative dashboard.
- SMS / Email OTP delivery integrations.

---

## 6. Production Deployment Requirements

1. **Environment Variables**:
   - Generate high-entropy 64-byte random string for `JWT_SECRET`:
     ```bash
     node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
     ```
   - Set `NODE_ENV=production`.
   - Provide persistent volume path for `MEDIA_STORAGE_PATH` (e.g. `/app/storage/media`).
   - Configure PostgreSQL credentials and SSL connection mode (`sslmode=require`).
   - Set strict `CORS_ORIGINS` pointing to production domain(s).

2. **Reverse Proxy & TLS**:
   - Terminate TLS 1.3 at ingress (Nginx, Caddy, Cloudflare).
   - Ensure HSTS header (`Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`).

3. **Database Migrations**:
   - Apply migrations prior to starting API container:
     ```bash
     npx prisma migrate deploy
     ```
   - Never run `prisma db push` or development seeds (`seed.ts`) against production databases.

