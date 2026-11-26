# EncryptUs Secure Media Messenger — Core Web V1

**High-Security Encrypted Media Transfer Platform** for sending confidential images and videos between authorized users with client-side encryption, granular recipient access controls, and tamper-evident auditing.

---

## Core Features (Core Web V1 Release Candidate)

- **Client-Side AES-256-GCM Encryption**: Files are encrypted in browser memory using the Web Crypto API (`window.crypto.subtle`) before upload. Nonces and keys are generated using CSPRNG.
- **Secure Ephemeral Media Viewer**: Media is decrypted in-memory into sandboxed Blob URLs and immediately revoked upon modal close or navigation.
- **Sender-Controlled Access Policies**:
  - Expiration time limits (after send).
  - Maximum view limits with atomic transactional enforcement.
  - Viewing duration countdown timers.
  - Dynamic watermark overlays (authorized viewer name, timestamp, session code).
  - Immediate sender revocation.
- **Secure Sharing Links & Zero-Network QR Codes**:
  - 256-bit entropy random tokens.
  - Optional SHA-256 passphrase challenges with 5-attempt brute-force lockouts.
  - Local client-side SVG QR code generation without leaking secret tokens to external APIs.
- **Direct & Group Conversations**: Authenticated messaging with BOLA/IDOR-protected media sharing and automated recipient authorization.
- **Tamper-evident audit logging**: hash-chained, append-only (database-enforced) log with externally anchored signed checkpoints. See docs/AUDIT_INTEGRITY.md for what it does and does not protect against.

---

## V2 — Recipient-side encryption (status: implemented, partially verified)

New secure media is encrypted in the browser and the file key is wrapped **separately for each recipient's public key**
(ECDH P-256 → HKDF-SHA256 → AES-256-GCM). The server stores ciphertext and wrapped keys; it never receives the plaintext
file key and holds no recipient private key.

| Level | Meaning | Status |
|---|---|---|
| Server-side encrypted storage | Server keeps files encrypted at rest | Files are stored only as client-made ciphertext |
| Recipient-side encryption | Server cannot unwrap the file key | **Implemented** for new media (`encryptionVersion = 1`) |
| Verified end-to-end encryption | Above + authenticated keys/senders + trusted client delivery | **NOT achieved** (see SECURITY.md "Trust model") |
| Legacy server-key media | Key stored on the server (pre-V2 items) | Still readable, labelled "not end-to-end", new legacy uploads **disabled** by default |

**Release status: release CANDIDATE, not certified production-ready.** Several release gates are BLOCKED or partial (see [docs/PRODUCTION_READINESS.md](docs/PRODUCTION_READINESS.md)). Do not describe it as zero-knowledge or verified end-to-end encrypted.

### Flow
1. On first login the browser generates an ECDH P-256 key pair; the **private key is a non-extractable WebCrypto key stored in IndexedDB**, only the public key is registered (`POST /keys`).
2. *Secure Send*: client fetches each member's active public key (`GET /keys/conversations/:id`), generates a random 256-bit file key, encrypts the file (AES-256-GCM, 1 MiB chunks, authenticated position + end marker + media id), wraps the file key once per recipient (context = media id + recipient id + key id), uploads ciphertext **and** envelopes in one transaction (`POST /media/e2ee`), then posts the message.
3. *Secure Viewer*: client fetches **its own** envelope, unwraps locally (no view consumed if it cannot), calls `POST /media/:id/open` (server enforces expiry / revocation / view limit atomically), downloads ciphertext for that session, verifies size + SHA-256, decrypts and authenticates every chunk locally, renders.
4. *Links*: the file key is wrapped under a random link secret placed only in the URL `#fragment` (never sent to the server). Link access is a bearer capability.

### Apply the migration
```bash
cd apps/api
npx prisma migrate deploy      # applies 0_init and 1_recipient_keys (additive; existing media stay legacy, encryptionVersion = 0)
npx prisma generate
```

### Run the tests
```bash
cd packages/crypto && npm install && npm test        # 20 crypto tests
cd apps/api        && npm install && npx prisma generate && npm test   # 72 tests (in-memory Prisma fake)
cd apps/web        && npm install && npm run build   # type-check + production build
# Postgres-backed check of the migration (needs Docker):
docker compose up -d postgres && cd apps/api && npx prisma migrate deploy
```
Docker note: the web image now builds from the **repository root** (`docker compose build web`) because it imports `packages/crypto`.

---

## Architecture & Security Documentation

- **Implementation & Audit Status**: See [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md)
- **Security & Threat Model**: See [SECURITY.md](SECURITY.md)
- **High-Level Architecture**: See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **API reference (V2 endpoints)**: See [docs/API.md](docs/API.md)
- **Roadmap / known gaps**: See [ROADMAP.md](ROADMAP.md)
- **Threat Model Specifications**: See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)

---

## Quickstart & Local Development

### Prerequisites
- Node.js >= 20.x
- Docker & Docker Compose (optional for local database & services)

### 1. Install Dependencies
```bash
# In apps/api
cd apps/api && npm install

# In apps/web
cd ../web && npm install
```

### 2. Environment Setup
```bash
cp .env.example .env
cp .env.example apps/api/.env
```

Ensure `apps/api/.env` points to your PostgreSQL instance or start services using Docker Compose:
```bash
docker compose up -d postgres redis
```

### 3. Database Migration & Seed
```bash
# Generate Prisma Client & Run Migrations
npm run db:generate
npm run db:push

# Optional: Seed development demo accounts
npm run db:seed
```
*Demo Accounts (Development Only — Password: `password123`)*:
- `alice@example.test`
- `bob@example.test`
- `charlie@example.test`

### 4. Run Development Servers
```bash
npm run dev
```
- Web Application: `http://localhost:3001`
- API Server: `http://localhost:3000`

---

## Production Deployment (Docker Compose)

The repository provides multi-stage Alpine Dockerfiles for the API and Web applications with non-root security contexts.

### 1. Configure Production Secrets
In `.env`, generate a strong 64-byte random string for `JWT_SECRET`:
```bash
node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
```
Set `NODE_ENV=production` and configure your production database credentials and `CORS_ORIGINS`.

### 2. Build & Launch Containers
```bash
docker compose up -d --build
```
Containers started:
- `encryptus-api`: NestJS API runtime on port 3000
- `encryptus-web`: Nginx reverse proxy & static SPA on port 3001
- `encryptus-db`: PostgreSQL 16
- `encryptus-redis`: Redis 7
- `encryptus-storage`: MinIO S3-compatible storage

### 3. Verify Health
```bash
curl http://localhost:3000/api/health
# Response: {"status":"ok","service":"encryptus-api","version":"1.0.0-rc",...}
```

---

## Testing & Quality Assurance

```bash
# Run crypto + API suites (install deps in packages/crypto and apps/api first)
npm test

# Run API end-to-end tests
npm run test:e2e

# Full production build verification
npm run build
```

---

## License & Compliance

Proprietary — EncryptUs Secure Media Platform. All rights reserved.
