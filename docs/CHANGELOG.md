# Changelog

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
