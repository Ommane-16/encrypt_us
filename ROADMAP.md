# Roadmap / Known Gaps (honest status; authoritative gate table: docs/PRODUCTION_READINESS.md)

Done since the first release candidate: per-recipient envelopes; key registry with rotation/revocation; sender signing keys and signed manifests; safety numbers, key pinning and key-change blocking; Argon2id passphrase-encrypted key backup and recovery; cookie sessions + CSRF; atomic secure-link state on PostgreSQL; hash-chained audit log with signed checkpoints; least-privilege DB roles; hardened production compose; real-browser tests.

Still open:
1. Key transparency / witnessed key directory; native or signed client delivery (the server still delivers the web app's JavaScript).
2. Streaming / bounded-memory encryption and chunked upload with resume (peak memory is ~5x file size; see PRODUCTION_READINESS.md).
3. E2EE text messages; metadata minimisation.
4. E-mail verification, password reset, MFA/passkeys; registration no longer revealing existing accounts.
5. Organizations, org-to-org sharing, device registry (multi-device keys), request/approval workflow, per-recipient selective sharing UI.
6. E-mail/SMS invitations, object storage (MinIO/S3), WebSockets (push revocation, presence).
7. Admin dashboard and forensic tooling (`apps/admin` is still the Vite template).
8. OpenAPI generation; CI execution of .github/workflows/ci.yml; container scan results; PostgreSQL integration through Prisma (engine download blocked in the build sandbox).
9. Camera-based QR scanning for contact verification (QR display and code paste exist).
