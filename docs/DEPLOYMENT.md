# Deployment guide

**Verified here**: Compose YAML parses; the production-config gate, readiness endpoint, least-privilege roles, migrations, backup/restore drill and audit tooling were exercised against real PostgreSQL. **NOT verified here (no Docker in the build sandbox)**: image builds, `docker compose up`, Caddy certificate issuance, container vulnerability scans, nginx syntax (`nginx -t`). Run those in staging before production.

## 1. Prerequisites
A host with Docker + Compose v2, a DNS name pointing at it (ports 80/443 open), and an off-host place for backups and audit checkpoints.

## 2. Secrets (never in Git)
`cp .env.production.example .env.production`; fill `DOMAIN`, three **different** database passwords, and `JWT_SECRET` (`openssl rand -base64 48`). The API refuses to start with weak/placeholder values (`productionConfigProblems`).

## 3. Database roles and migrations
1. `docker compose -f docker-compose.prod.yml --env-file .env.production up -d postgres`
2. As the admin role run `deploy/postgres/roles.sql` (`psql -v mig_pw=... -v app_pw=...`).
3. `docker compose -f docker-compose.prod.yml --env-file .env.production run --rm migrate` (uses the MIGRATOR role).
4. Run the post-migration GRANT/REVOKE block at the end of `roles.sql` (app role: DML only; no UPDATE/DELETE/TRUNCATE on `"AuditLog"`; owns nothing, so it cannot disable the audit triggers). Repeat after every migration that adds tables.
5. `docker compose -f docker-compose.prod.yml --env-file .env.production up -d`

## 4. Topology and hardening
Only Caddy publishes ports (TLS via Let's Encrypt, HSTS). `web` (nginx-unprivileged, uid 101, CSP without script `unsafe-inline`, `wasm-unsafe-eval` only for Argon2id) and `api` (non-root, read-only root filesystem, all capabilities dropped, no-new-privileges, 1 GiB memory cap) run on internal networks; `postgres` is reachable only from the migrate/api containers. `TRUST_PROXY_HOPS=1`: nginx sets the real client IP (from Caddy's header on the private network) and the API trusts exactly that one hop.
**Pin images by digest** (`image: postgres:16-alpine@sha256:...`, Dockerfile `FROM node:22-alpine@sha256:...`) through your registry mirror; the repository uses floating tags because digests could not be resolved offline.

## 5. Operations
- Health: `GET /api/health` (liveness), `/api/health/ready` (DB + audit chain). Alert on the log marker `AUDIT_INTEGRITY_FAILURE`.
- Audit checkpoints: schedule `node dist/audit/cli.js checkpoint` (e.g. hourly) from a host holding the Ed25519 key, shipping the JSONL off-host (AUDIT_INTEGRITY.md).
- Backups: `deploy/backup.sh` / `deploy/restore.sh` (BACKUP_AND_DISASTER_RECOVERY.md).
- Upgrades / rollback: build new images → `migrate` job → rolling restart. Roll back by redeploying the previous images (migrations are additive); restore a backup for data. Test in staging with a production-like backup first.
- Uploads/downloads are streamed (measured +3 MiB RSS for 192 MiB). Mount a **private durable volume** at `TRANSFER_STORAGE_PATH` (shared by all API instances), size it for `TRANSFER_USER_QUOTA_BYTES` × users plus 2× the largest in-flight file (assembly), and keep proxy body limits at ≈4 MiB (parts are 1 MiB + 16 B) with request/response buffering off (see `apps/web/nginx.conf`). Back up the transfer volume together with PostgreSQL.
- Logs: structured events go to stdout; ship them to a central store. Secrets are never logged by application code (verified by search, not by an automated scanner).

## Verification status (V6)
The steps above were **not executed in V6** (no Docker daemon or PostgreSQL available). Treat the first real deployment as an acceptance test: build both images, run `docker compose -f docker-compose.prod.yml --env-file .env.production up -d`, confirm Caddy obtains a certificate, run `migrate`, apply `deploy/postgres/roles.sql`, perform a backup/restore drill, and scan images (Trivy/Grype) and dependencies (`npm audit`) before exposing the service. Pin base images by digest. Keep `mem_limit` ≥ 1 GiB until streaming transfers exist (docs/STREAMING.md).
