# Testing strategy and actual results (last full run, same working tree as this archive)

| Suite | Command | Result | What it is (and is not) |
|---|---|---|---|
| Crypto | `cd packages/crypto && npm test` | **28 / 28 pass** (+ strict `tsc`) | Web Crypto + Argon2id module: round trips, tamper/truncate/reorder/splice, envelopes, signing, safety numbers, backup |
| API unit/integration (default) | `cd apps/api && npm test` | **99 / 99 pass** | Services against an **in-memory Prisma fake**: keys, media, sender auth, full client workflow (real web client code against real services), config gate. The fake is NOT a database |
| API over HTTP | `npm run test:e2e` | **24 / 24 pass** | Real `AppModule` + real `configureApp` (helmet, CORS, trust-proxy) + passport + CSRF guard + throttler via supertest; fake persistence |
| PostgreSQL | `npm run test:pg` (non-root user) | **40 / 40 pass** | Real PostgreSQL (embedded binaries), real migrations, real concurrent connections: secure links (limits 1/2/5, lockout, 30 randomized interleavings), audit chain + checkpoints + migration backfill, least-privilege roles. Raw SQL via `pg`, **not Prisma Client** |
| Real browser | `npm run build` in apps/web, then `npm run test:browser` | **11 / 11 pass** (last undisturbed run) | Chromium (Playwright API, bundled Chromium), production SPA build, production CSP parsed from `nginx.conf`, independent contexts (profiles) with real IndexedDB/Web Crypto/Argon2 WASM; fake persistence behind the API. History: individual scenarios were flaky in earlier runs (timing/rate-limit/navigation artefacts, fixed in the tests); do not run two suites at once on a small machine |
| Static | `tsc -b` (web), `tsc --noEmit -p tsconfig.build.json` (api), `oxlint` | web clean; api: 5 `TS7006` implicit-any errors only because Prisma Client could not be generated offline (none elsewhere); oxlint 0 errors / 17 warnings | |
| Dependencies | `npm audit --omit=dev` ×3 | **0 vulnerabilities** | Full `npm audit` (api) still lists 2 high findings (`tmp`, `undici` via dev-only `@nestjs/mau`); not shipped in the runtime image (`npm ci --omit=dev`). Accepted, build-time only |
| Secrets | pattern grep | none found (placeholders/test constants only) | Not a substitute for gitleaks (in CI definition) |
| Backup/restore drill | scripted run (see BACKUP_AND_DISASTER_RECOVERY.md) | pass | Run manually on real PostgreSQL; not part of `npm test` |

**Browser scenarios covered**: profile isolation; keys non-extractable in IndexedDB; cookie httpOnly/SameSite; encrypted send with request/DB inspection (no plaintext, no passphrase, no private JWK); recipient decrypts locally, bytes identical; outsider denied on every media route; tampered ciphertext refused; key-change warning (cannot mark verified); recovery in a third profile (wrong passphrase refused); revocation; session expiry → login; logout invalidates cookie; no CSP violations.
**Not covered in a browser**: Firefox/WebKit; mobile layouts; concurrent secure-link access (covered on PostgreSQL instead); QR camera scan; the contact-verification success path through the UI (covered in the client workflow tests); keyboard/accessibility audits (labels and roles were added, no automated a11y run).
**Test changes you should know about**: 5 mock-based secure-link tests were replaced by PostgreSQL tests (the mocks asserted behaviour that production rolls back); 3 auth tests were rewritten for Argon2id/sessions; one mock was extended for the idempotent-send lookup. Assertions were not weakened.
**Not performed**: container scans, DAST/fuzzing beyond the format-mutation tests, load testing, Prisma-Client-against-PostgreSQL, CI execution.

## V6 results (2026-11-30) — what was and was not run
| Suite | Result | Caveats |
|---|---|---|
| `packages/crypto` (existing) | **28/28 pass** | Run via a custom `vitest`→`node:test` shim; `hash-wasm` was **stubbed with PBKDF2** (not Argon2id) so the 3 backup tests did not exercise the real KDF |
| `packages/crypto/test/stream.test.ts` (new) | **25/25 pass** | incl. 192 MiB memory test (+7.0 MiB RSS) and buffered control (+171 MiB for 64 MiB); single run, Node 22, not a browser |
| `packages/crypto/test/transparency.test.ts` (new) | **11/11 pass** | RFC 6962 vectors; exhaustive proof checks for small trees |
| `tsc --noEmit` (crypto) | clean except `hash-wasm` not installed | |
| API unit / e2e / PostgreSQL / browser / lint / audit | **NOT RUN in V6** | no `node_modules`, no npm network, no Postgres/Docker. V5's numbers above are unconfirmed |
Re-run on a networked machine with the official runner: `npm run install:all && npm test`. The new tests use only the vitest API subset (`describe/it/expect`, `rejects.toThrow`, `.not`) already used by the existing suite; the memory test uses `process.memoryUsage()` (Node environment).

**V7 addendum:** `packages/crypto/test/resume.test.ts` (8 tests, mandatory resume ledger) added; full crypto package now **72/72** under the same harness caveats (PBKDF2 stand-in for Argon2id; custom vitest shim).

**V7b:** `npm run test:browser` (crypto): **9/9 pass** in Playwright Chromium (hash-wasm stubbed; Argon2id not exercised). Unit suites unchanged: 72/72 under the Node harness.

## Transfer module results (executed in this environment)
- Node: crypto 72/72, transfer 22/22. Real Chromium: IndexedDB ledger 9/9; transfer acceptance 12/12 (200 MiB: interrupt → reload → resume → cross-profile verify; wrong key, tampered storage, third party, edited source all refused). Mutation checks: 4/4 caught.
- Memory: strict target (browser growth < 100 MiB for 200 MiB) **NOT MET** — measured 358–442 MiB (≈1.8–2.2× file; ~51% reclaimable after GC). JS heap is bounded; the growth is renderer native memory. Regression guard is 3× (recalibrated from an initial 1.5× guess after repeated measurement; whole-file buffering is ≈5×).
