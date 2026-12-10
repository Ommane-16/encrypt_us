# Project execution state (V9)

Single source of truth. Release label: **below "Release Candidate"** (see PRODUCTION_READINESS.md for the reasons).

## Environment facts (they bound what could be verified)
* Node 22; npm registry reachable; PostgreSQL 16 and Redis installed with apt; **no Docker, no Chromium/Playwright, `binaries.prisma.sh` blocked, no SMTP server, no S3**.
* Prisma client generated with placeholder engine paths (`PRISMA_SCHEMA_ENGINE_BINARY`, `PRISMA_QUERY_ENGINE_LIBRARY` → dummy files); the schema uses `engineType="client"` + `@prisma/adapter-pg`. `prisma migrate` / `prisma validate` **could not run**; migrations (`apps/api/prisma/migrations/0…10`) are plain SQL, applied to real PostgreSQL by the test harness. Use `npx prisma migrate deploy` on a networked machine.
* Embedded Postgres refuses root: run `npm run test:pg` as an unprivileged user, with Redis running (`redis-server --daemonize yes`).

## Checklist (final)
| # | Requirement | State |
|---|---|---|
| 1 | Baseline preserved (E2EE files, chunked transfer, envelopes, signatures, links, sessions) | done, all regression suites green |
| 2 | Organizations (create, settings, invitations, roles, org conversations/files, external collaborators, activity, classification policy, tenant isolation) | **done + tested** (backend) · web modal built, not browser-run |
| 3 | Admin dashboard (apps/admin) | **built** (login+MFA, overview, users, orgs, security events, audit + verify, system/config); API tested; UI **never run in a browser**; configuration is read-only |
| 4 | E2EE messaging (1:1, groups, signed, verified-before-decrypt, history, search, unread, delete, attachments) | **done + tested** (docs/MESSAGING.md) |
| 5 | Auth: email verification, password reset, TOTP MFA, sessions, logout-all, recovery | **done + tested**; **passkeys/WebAuthn: NOT implemented**; SMTP unverified |
| 6 | Key transparency integration | **NOT done** (safety numbers + pinning exist; no persistent log, no client proof verification) |
| 7 | Transfer: S3 adapter | **NOT done** (local volume only); browser memory **not measured** |
| 8 | Real-time (WS, auth, per-delivery authz, presence, reconnect sync, Redis fan-out) | **done + tested** |
| 9 | Security hardening review | partial: see "Security findings" in PRODUCTION_READINESS.md; no independent review; `npm audit --omit=dev`: 0 vulnerabilities after upgrading nodemailer; no independent review |
| 10 | Audit: org/admin/auth/MFA events, hash chain verification | done; database-level tamper evidence only |
| 11 | UI polish pass | **partial**: new screens follow existing styles; no full consistency/accessibility audit, no mobile test |
| 12 | Integrated testing incl. **real browser E2E** | real-stack API/WebSocket/DB tests done; **browser E2E not possible here** |
| 13 | Deployment readiness | configs updated, **Docker images never built, CI never run, `prisma migrate` never run** |
| 14 | Documentation | reconciled below; older history docs (IMPLEMENTATION_STATUS, ROADMAP) are stale |

## Tests actually executed (final run)
| Suite | Command | Result |
|---|---|---|
| crypto | `cd packages/crypto && npx vitest run` | 78/78 (incl. 6 new message tests; ~160 s) |
| transfer | `cd packages/transfer && npx vitest run` | 25/25 |
| API unit | `cd apps/api && npx vitest run` | 102/102 |
| API HTTP e2e | `npx vitest run --config ./vitest.config.e2e.ts` | 24/24 |
| PostgreSQL integration (real Nest app over TCP, real PostgreSQL, Redis, separate users) | `npx vitest run --config ./vitest.config.pg.ts` | **115/115 in 12 files**: transfer 14, links(PG) 17, realtime 7, organizations 9, messages 10, links(real stack) 6, account security 6, admin 9, auth 7, features 7, audit 19, roles 4 |
| Typecheck (crypto, transfer, api, web, admin) | `npm run typecheck` | clean |
| Production builds | `nest build`; `vite build` (web, admin) | succeed |
| 192 MiB end-to-end transfer | inside the PG suite | peak RSS growth 5-7 MiB (Node, server+client in one process) |
**Not run:** Playwright/browser tests, Docker builds, CI, `prisma migrate/validate`, SMTP delivery, S3, load tests, dev-dependency audit, the full `backup.sh`/`restore.sh` drill (only the transfer-volume archive step was exercised), `apps/api` `test:browser`.

## What a new session should do next
1. On a machine with Docker + Chromium: build images, run `docker compose -f docker-compose.prod.yml config`, run a Playwright flow: register → verify email (outbox) → login+MFA → org → message → secure file send (interrupt + resume) → link → admin console. Measure browser memory.
2. Integrate key transparency (server append-only log table + signed tree heads, client proof check in `observePeer`).
3. Implement WebAuthn passkeys; S3 `BlobStore`.
4. Independent security review; fix findings; run `npm audit`.
