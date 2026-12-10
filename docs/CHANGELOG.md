# Changelog
## V8
- Chunked, resumable encrypted transfer integrated end to end (PostgreSQL-backed sessions, BlobStore, Range downloads, manifest v2 `partsRoot`, streaming browser client). Removed Multer/legacy/buffered paths. npm workspaces; transfer package in root flows. New real-stack PostgreSQL integration tests. See PROJECT_EXECUTION_STATE.md.

## Unreleased (release candidate)
### Security (critical)
- Secure links: failed-passphrase counters now persist (previously rolled back with the exception); 5th failure permanently revokes; view limits are enforced by atomic SQL under concurrency; passphrases use salted Argon2id (SHA-256 links are revoked by migration); generic denial errors.
- Browser auth rebuilt: httpOnly/SameSite=Strict cookie sessions with server-side revocation, CSRF + Origin enforcement, Argon2id passwords (bcrypt upgraded on login), account lockout, trusted-proxy handling; `localStorage` tokens removed.
- Production login page no longer shows development credentials; seed refuses to run in production.
- nginx CSP: removed script `unsafe-inline`, added `wasm-unsafe-eval` (required for Argon2id), removed third-party fonts, stricter headers.
### Cryptography
- Per-recipient ECDH/HKDF/AES-GCM envelopes; separate ECDSA signing key; signed media manifests; safety numbers, key pinning and blocking key-change warnings; Argon2id-encrypted private-key backup and recovery.
### Integrity / operations
- DB-enforced hash-chained append-only audit log, SQL verifier, signed external checkpoints, CLI, periodic check, readiness endpoint; least-privilege DB roles; encrypted backup/restore with verification; hardened production compose, Caddy TLS proxy, CI workflow (not yet executed).
### Fixed
- BigInt JSON serialization crash on messages with media; retry-unsafe message send; web image build lacked crypto package dependencies.
### Changed / removed
- Replaced 5 mock-based link tests with PostgreSQL tests (the mocks asserted rolled-back behaviour); updated 3 auth tests to the new contract; legacy server-key uploads disabled by default.
### Known open items: see docs/PRODUCTION_READINESS.md.

## V6 working tree
### Added
- `packages/crypto/src/stream.ts`: bounded-memory streaming encrypt/decrypt, `ChunkCipher`, resume offsets, nonce-reuse ledger (no wire-format change). 25 tests.
- `packages/crypto/src/transparency.ts`: Merkle log verification, signed tree heads, key-binding leaves. 11 tests.
- docs: STREAMING.md, KEY_TRANSPARENCY.md, FEATURE_COMPLETION_MATRIX.md, PROJECT_EXECUTION_STATE.md.
### Changed
- `index.ts`: additive exports (`TAG_SIZE`, `NONCE_PREFIX_SIZE`, `MAX_CHUNKS`, `chunkIv`, `chunkAad`) and re-exports of the two new modules. `aad` was renamed `chunkAad` and exported; behaviour unchanged (28 existing tests pass).
- IMPLEMENTATION_STATUS.md: removed "Ready for Production Freeze" and "Authenticated Streaming" claims (unsupported).
### Not changed (and why)
- NestJS/Prisma/React code: cannot be compiled or tested in the V6 environment.

## V7 working tree
- Added `src/resume.ts` (mandatory authenticated resume ledger, `LedgerStore`, `MemoryLedgerStore`) + 8 tests; new error codes `LEDGER_TAMPERED`, `LEDGER_BEHIND`, `LEDGER_STORE_FAILED`.
- Environment unchanged since V6 (no npm network, Docker daemon, PostgreSQL): full-stack phases of the V7 master prompt remain unexecuted.

- V7b: `src/idb-ledger.ts` (IndexedDbLedgerStore) + `test-browser/idb-ledger.browser.mjs`; `test:browser` script.

## V7c — `packages/transfer` (resumable, chunked, verified transfer)
- New package: protocol, server service, HTTP handler, browser client. Parts-based upload (out-of-order/duplicate-safe, immutable parts, idempotent complete), Range/ETag/If-Match download, owner-scoped sessions, quotas/expiry/cleanup, OBJECT_CORRUPT fail-fast.
- Client integrates the mandatory resume ledger (IndexedDB) and re-verifies already-sent prefix on resume (SOURCE_CHANGED).
