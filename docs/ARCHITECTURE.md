# EncryptUs - High-Security Encrypted Media Transfer Platform

## Architecture Overview

This document describes the current (v1.0.0-rc1) architecture of an encrypted media transfer platform with sender-controlled access policies.

### Core Principles
1. **Client-side encryption**: Media is encrypted in the sender's browser (AES-256-GCM, Web Crypto) before upload. The server stores only ciphertext.
2. **Per-recipient wrapped file keys**: each file key is wrapped separately for every recipient (ECDH P-256 → HKDF → AES-GCM) in the browser; the server stores only wrapped keys and cannot unwrap them. It still supplies public keys and the web client's code, so this is not verified end-to-end encryption (see CRYPTOGRAPHIC_DESIGN.md §7). Legacy (pre-V2) media remains server-key encrypted and is labelled as such.
3. **Strong Recipient Authentication**: Access is strictly gated by verified identities.
4. **Device-Bound Access (planned)**: Device registration and per-device key wrapping are not yet implemented.
5. **Controlled Media Viewing**: Media is only decrypted in memory within the secure viewer, preventing normal OS file access.
6. **Capture deterrents**: Dynamic watermarking and viewer restrictions deter, but cannot prevent, screenshots, screen recording or photographing the screen.
7. **Explicit Camera & Location Gating**: Optional sender policies to require camera/location permissions before viewing.
8. **Forensic Attribution**: Tamper-evident logging, dynamic/moving watermarking (User/Device/Session/Location), and strict network+location monitoring form a chain of custody for identifying leaks.

### High-Level Architecture
```mermaid
graph TD
    Sender[Sender Client] -->|Encrypts Media + Key| API_GW[API Gateway / TLS 1.3]
    Recipient[Recipient Client] -->|Authenticates & Requests Media| API_GW
    API_GW --> Auth[Authentication & Authz Service]
    API_GW --> Metadata[Media Metadata Service]
    API_GW --> KMS[Key Management Service]
    API_GW --> Audit[Audit Service]
    Metadata --> Storage[(Encrypted Object Storage)]
```

### Components

#### 1. Backend (NestJS / Node.js)
- **Framework**: NestJS (TypeScript)
- **Database**: PostgreSQL for relational metadata, users, devices, access policies, audit logs.
- **Cache/Events**: Redis for session management and real-time revocation events via WebSockets.
- **Storage**: S3-compatible encrypted object storage for ciphertext media.

#### 2. Web Admin (React / Vite)
- Administrative interface for organizational control, policy management, and audit log review.

#### 3. Client Apps (iOS/Android/Web)
- Implements secure key generation, envelope encryption (AES-256-GCM / XChaCha20-Poly1305).
- Employs secure enclaves/hardware-backed keystores.
- Secure Viewer with FLAG_SECURE (Android) / Screen Capture detection (iOS).

### Cryptographic Flow (V2 media, as implemented)
1. **Key registration**: the browser generates an ECDH P-256 pair (private key non-extractable, kept in IndexedDB); the public key is registered and becomes the user's single ACTIVE key (`UserPublicKey`).
2. **Upload** (`POST /media/e2ee`, one DB transaction):
   - Client picks `mediaId`, generates the FEK, encrypts (AES-256-GCM chunks), computes SHA-256 of the ciphertext.
   - Client wraps the FEK once per conversation member (including itself) using `packages/crypto`.
   - Server validates sizes/checksum (completeness), membership, that each envelope targets that recipient's *current* ACTIVE key, then stores the file, `Media`, `AccessPolicy`, `MediaRecipient` rows and `MediaKeyEnvelope` rows atomically. Retries with the same `mediaId` + ciphertext are idempotent.
3. **View**: `GET /media/:id/envelope` (own envelope only) → local unwrap → `POST /media/:id/open` (atomic policy + view-limit enforcement, creates a viewing session) → `GET /media/:id/ciphertext?session=` → local verify + decrypt.
4. **Revoke**: owner revokes a recipient or everyone → `MediaRecipient.isRevoked` and the envelopes are marked REVOKED; the server stops serving the envelope/ciphertext. Key revocation revokes all envelopes under that key.

### Data model additions (migration `1_recipient_keys`)
- `UserPublicKey(id, userId, version, algorithm, publicKey, fingerprint, status ACTIVE|ROTATED|REVOKED, createdAt, rotatedAt, revokedAt, revokedReason)` — unique `(userId, version)`, `(userId, fingerprint)`, and a partial unique index allowing at most one ACTIVE key per user.
- `MediaKeyEnvelope(id, mediaId, recipientId, recipientKeyId, envelopeVersion, algorithm, ephemeralPublicKey, salt, iv, wrappedKey, status, createdAt, revokedAt)` — unique `(mediaId, recipientId, recipientKeyId)`; FK to media (cascade), user (cascade), key (restrict).
- `Media.encryptionVersion` (0 legacy / 1 recipient envelope), `ciphertextSize`, `chunkSize`.

### Legacy compatibility
`encryptionVersion = 0` (server-key) rows are **no longer readable**: the legacy upload/access/link code was removed. Rows may remain in an old database as inert tombstones; they cannot be opened or linked.

### Known architectural limits
Transfer is chunked, resumable and streamed in both directions (STREAMING.md); sessions/parts live in PostgreSQL (`UploadSession`, `UploadPart`), ciphertext in a private `BlobStore` (local volume; shared volume required for >1 API instance). Default limits: 5 GiB/file, 20 GiB/user. Remaining limit: in-browser *preview* is memory-bound (256 MiB cap).
