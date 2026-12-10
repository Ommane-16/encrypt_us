# Production readiness (V9)

**Release label: NOT a Release Candidate. Closest honest description: "functionally broad, API-verified pre-release".** Reasons it does not qualify:
1. **No real-browser end-to-end test has been run** (no Chromium in the build environment). All UI (web app, admin console) is verified only by typecheck and production build; the API behind it is verified on the real stack.
2. **Docker images, the CI workflow, `prisma migrate deploy`, SMTP delivery and the full backup/restore drill were not executed.**
3. Missing: passkeys/WebAuthn, integrated key transparency, S3-compatible storage, editable admin policy, a signed group roster, forward secrecy.
4. No independent security review, no staging deployment, no load test, `npm audit --omit=dev` was run (0 vulnerabilities) but dev dependencies and transitive risk beyond npm's database are not assessed.

**Verified on the real stack (PostgreSQL + Redis + real HTTP/WebSocket, separate users): 115 PostgreSQL-backed tests plus 102 unit, 24 e2e, 78 crypto, 25 transfer.** See PROJECT_EXECUTION_STATE.md for the exact table.

## Security findings from this phase (found by tests, fixed)
| Finding | Severity | Fix |
|---|---|---|
| WebSocket presence race: `hello` was sent before presence registration; a quick connect/close could leak a permanent "online" entry or flicker multi-tab users offline | Medium | presence registered before `hello`; per-socket operations serialized |
| Message envelopes were served without their algorithm field (clients rejected them) | Functional | fixed; covered by tests |
| Outsiders could distinguish validation errors from authorization errors when posting messages | Low | membership checked before payload validation |
| Expired-but-pending organization invitation blocked re-inviting the same address | Low | expired invitations retired on re-invite |
| Backup scripts ignored the new transfer volume (restore would have lost every uploaded file) | **High (data loss)** | `TRANSFER_DIR` / `RESTORE_TRANSFER_DIR` added; partial uploads excluded |
| Dockerfiles assumed per-app lockfiles (would not build after the workspaces change) | Build | rewritten for the workspace layout (**unbuilt**) |
| Plaintext chat was accepted by the server | High (for the E2EE claim) | refused (`PLAINTEXT_DISABLED`); DB CHECK forbids `content` on `SECURE_TEXT` |
| `nodemailer@7` (added this session) carried a high-severity advisory cluster (address-parser/domain bypasses, DoS, TLS) found by `npm audit` | High | upgraded to 10.6.6; `npm audit --omit=dev` = **0 vulnerabilities** (run at the end of V9; dev-dependency advisories not reviewed) |
| Org invitations could be accepted by whoever registered a victim's email address | High | acceptance requires a verified email |

## Known release-blocking or high-impact limitations
* Account takeover is password+TOTP only; no passkeys. TOTP secrets are encrypted with `MFA_ENCRYPTION_KEY` (env); losing it locks MFA users out (recovery codes are hashed separately and still work).
* Key authenticity at first contact rests on the server unless users compare safety numbers (no key transparency). A malicious server delivering modified frontend code defeats browser E2EE entirely.
* Classification labels are stored with the media but are not inside the signed manifest; a malicious server could alter a label (not content).
* Admin console and web UI are unverified in a browser; CSP for the admin app shares the web app's policy.

---

# Earlier history (V5–V8; some statements are superseded)

# Production readiness: release-gate report

**Verdict: release CANDIDATE. NOT declared production-ready.** Gate E (deployment) is BLOCKED in the build environment and several features in the original specification are not built. Every statement below is backed by the test evidence in TESTING_STRATEGY.md or is marked otherwise.

> **Update (V8, this session):** npm, PostgreSQL 16 and Redis were available. Executed and passing: `packages/crypto` 72/72, `packages/transfer` 25/25, API unit 101/101, API HTTP e2e 24/24, **PostgreSQL integration 73/73** (includes the new real-stack transfer and secure-link suites with separate users), web typecheck + production build, API production build, root `npm run typecheck`. **Not executed:** real-browser (Playwright/Chromium) tests, Docker image builds, the CI workflow itself, `prisma migrate`/`prisma validate` (the Prisma engine download host is blocked in this sandbox; migrations were applied as raw SQL to PostgreSQL by the test harness, and Prisma Client was generated with `engineType="client"`), load tests, and any organization/admin/MFA functionality (not implemented). The paragraph below is older history.
>
> **Provenance of evidence (older, kept as history).** The gate table below was written in V5 and is kept as *history*. Evidence labels: **[V5-claimed]** = reported by the V5 author, NOT re-run since (the V6/V7/V7b environments had no npm network, Docker or PostgreSQL); **[verified V7b]** = executed in the V7b session: `packages/crypto` 72/72 Node tests (custom vitest shim, Argon2id stubbed with PBKDF2 for 3 backup tests) and 9/9 real-Chromium IndexedDB-ledger checks. No gate in this table has been re-verified end-to-end since V5. The measured-limit line "Memory is NOT bounded" describes the running system, which still buffers whole files; the streaming library (bounded, verified) is not integrated into the API/web.

| Gate | Status | Met | Open / blocking |
|---|---|---|---|
| **A. Cryptographic integrity** | **PARTIAL** | AES-GCM chunked media with authenticated position/end; independent per-recipient envelopes bound to media/recipient/key; no FEK/private key sent or stored (instrumented requests + DB dump, in node and in Chromium); sender signatures; key separation; safety numbers + pinning + blocking key-change; encrypted backup + recovery tested in independent profiles; no silent downgrade (legacy uploads off, unsigned uploads refused) | Key transparency **[N]**; the server still delivers the web client's JS and public keys (malicious-server model not defeated); first-contact substitution undetected unless users verify; keys usable by same-origin script; no multi-device keys |
| **B. Application security** | **PARTIAL [V5-claimed, not re-run]** | httpOnly cookie sessions + server revocation; CSRF/Origin; Argon2id; lockout/throttling; atomic link limits; generic errors; strict config gate; object-level authorization tests (IDOR) | MFA/passkeys, e-mail verification, password reset **[N]**; registration reveals existing accounts; no org/device-level authorization (features not built); 2 dev-only high audit findings accepted; no external pentest; uploads are opaque ciphertext (no content scanning possible) |
| **C. Data integrity** | **PARTIAL [V5-claimed, not re-run]** | Real-PostgreSQL migration/constraint/concurrency tests; audit chain + signed checkpoints + least-privilege roles verified; backup/restore drill passed including failure paths | Prisma Client never run against PostgreSQL here; migrations 3–4 not tested on populated data; no PITR; checkpoint scheduling/off-host storage is operator work |
| **D. Browser verification** | **[V5-claimed] MET for the stated scope; not re-verified** | 11 real-Chromium scenarios, independent profiles, real IndexedDB/crypto | Chromium only; fake persistence behind the API; flaky history; several spec scenarios untested in UI (see TESTING_STRATEGY.md) |
| **E. Deployment** | **BLOCKED** | Hardened compose/Dockerfiles/Caddy/nginx written; config gate, readiness, roles, backup/restore verified in isolation | No Docker in the build environment: images not built or scanned, `docker compose up`/TLS/`nginx -t` unverified; images not digest-pinned; CI workflow never executed |
| **F. Release integrity** | **NOT MET** | Clean builds, all listed suites green, 0 production-dependency vulnerabilities, no secrets found, docs corrected | Gates E blocked; unbuilt spec features (organizations, approvals, invitations, admin, WebSockets, E2EE text); performance limits below; no CI run |

## Measured limits (Node WebCrypto, proxy for browsers; `packages/crypto`)
Encrypt ≈ 540–600 MB/s, decrypt ≈ 500–540 MB/s; wrapping the key for 100 / 500 recipients ≈ 61 / 262 ms; Argon2id backup ≈ 250 ms. *(Superseded.)* Transfer is now streamed and resumable: 192 MiB end to end at +3 MiB peak RSS in Node (server and client in one process). The old whole-file figures (≈5× file size) no longer apply. Still unmeasured: real-browser memory, slow-network behaviour, tab-close, behaviour at multi-GiB sizes, load with many concurrent uploads.

## Claims this project does NOT make
Zero-knowledge · verified end-to-end encryption · protection against screenshots, cameras, malicious extensions or compromised devices · protection from a malicious operator of the web server · tamper-proof auditing against a database superuser (it is tamper-*evident* with external checkpoints) · legal/regulatory compliance · production readiness.

---
## V6 update (2026-11-30)
**Assessment: suitable for DEVELOPMENT and internal evaluation only. NOT suitable for public beta or production.** Reasons, each concrete:
1. **No tenant isolation / RBAC / org features exist in code** (schema tables are unused). Enterprise use is not possible.
2. **No MFA, passkeys, SSO, password reset, e-mail verification.**
3. **Transfers are chunked/streamed and resumable** (docs/STREAMING.md). Remaining limits: local-disk `BlobStore` only (shared volume needed to scale out), in-browser preview memory-bound (256 MiB), no real-browser E2E run.
4. **Deployment is unverified** (no Docker/Postgres in the V6 environment; images never built or scanned in any session on record).
5. **V5's test counts were not re-run in V6** (toolchain unavailable offline). Only `packages/crypto` (64/64) is freshly verified. Treat the other suite numbers as unconfirmed until re-run with `npm run install:all`.
6. Key authenticity at first contact is still TOFU; key-transparency primitives exist but are not integrated (docs/KEY_TRANSPARENCY.md). A malicious server delivering modified JS defeats the model.
7. Audit chain is tamper-*evident*, and only against a DB admin who lacks the external checkpoints/signing key; checkpoint scheduling and off-host storage are operator tasks.

Gate changes in V6: **A (crypto)** — streaming primitives and transparency primitives added and verified; status stays PARTIAL. All other gates unchanged.
