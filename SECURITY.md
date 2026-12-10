> **Status (V9):** current verified scope, findings and limits are in `docs/PRODUCTION_READINESS.md`, `docs/THREAT_MODEL.md` and `docs/FEATURE_COMPLETION_MATRIX.md`. Where this file and those disagree, those win. Text messages and files are end-to-end encrypted *to the documented trust level* (no key transparency, no forward secrecy; a malicious server delivering modified frontend code defeats browser E2EE). Report vulnerabilities privately to the maintainers.

# EncryptUs — Security Architecture & Threat Model

> **Status:** V2 adds recipient-side encryption for new media. This is **not** verified end-to-end encryption, not zero-knowledge, and not production-ready — see "Trust model" below and ROADMAP.md.

_Document Version: 1.1 (Core Web V1 Release Candidate — Post-Audit Hardening)_

---

## 1. Threat Model & Scope

EncryptUs provides secure, sender-controlled encrypted media transmission over untrusted networks and cloud storage. The system guards against:

- **Untrusted/Compromised Infrastructure**: Plaintext media is never transmitted to or stored on the backend or object storage.
- **Unauthorized Media Interception (BOLA/IDOR)**: Direct access to media identifiers without verifiable ownership or recipient grants is rejected with 403 Forbidden.
- **Link Exposure & Interception**: Access links use high-entropy 256-bit opaque tokens, optional SHA-256 passphrases, automated brute-force lockouts, and zero-network QR code generation.
- **Data Tampering**: Cryptographic authentication tags (AES-256-GCM 128-bit tag) and SHA-256 ciphertext hashes prevent in-flight and at-rest payload modification.

---

## 2. Cryptographic Architecture

### Media Encryption (Client-Side)
1. **Algorithm**: Authenticated symmetric encryption using **AES-256-GCM** via the Web Crypto API (`window.crypto.subtle`).
2. **Key Generation**: A fresh, cryptographically random 256-bit File Encryption Key (FEK) is generated per file using `crypto.subtle.generateKey`.
3. **Initialization Vector (Nonce)**: A unique 96-bit (12-byte) IV is generated per encryption operation using `crypto.getRandomValues`. An IV is never reused.
4. **Ciphertext Integrity**: GCM mode automatically produces and validates a 128-bit authentication tag. If any byte of the ciphertext or tag is modified, `crypto.subtle.decrypt` aborts with an OperationError.
5. **Memory Sandboxing**: Plaintext files are read into ArrayBuffers, encrypted into Blobs, and the original ArrayBuffers are dereferenced. In the viewer, decrypted blobs are rendered via ephemeral Object URLs and revoked immediately upon modal closure or unmount (`URL.revokeObjectURL`).
6. **Key Wrapping & Distribution (V2, `encryptionVersion = 1`)**:
   - Files use AES-256-GCM in 1 MiB chunks with a random per-file 256-bit key (FEK), a random 8-byte per-file nonce prefix + 32-bit chunk counter (no nonce reuse under a key), and AAD = `mediaId|chunkIndex|isLastChunk` (detects reordering, truncation, splicing between files).
   - The FEK is wrapped **per recipient**: ephemeral ECDH P-256 with the recipient's public key → HKDF-SHA256 (random salt, info `encryptus-fek-wrap-v1`) → AES-256-GCM, AAD = `encryptus-envelope-v1|mediaId|recipientId|recipientKeyId`. An envelope therefore cannot be moved to another media, recipient or key.
   - The API rejects any upload containing key fields (`clientKeyMaterial`, `fek`, …), stores only envelopes, and has no code path that unwraps one.
   - **Legacy media (`encryptionVersion = 0`)**: the FEK is stored server-side. Such items are labelled "not end-to-end" in the UI; new legacy uploads are refused unless `ALLOW_LEGACY_UPLOADS=true`. Legacy is never presented as E2EE.

### Key custody (TEMPORARY mechanism — read the risks)
- Private keys are generated non-extractable (`extractable = false`) and persisted as `CryptoKey` objects in IndexedDB (never `localStorage`, never serialised, never sent).
- Risks: any script running in the app origin (e.g. XSS, a malicious dependency) can *use* the key while the browser profile is available; there is **no passphrase protection, backup or recovery** (clearing site data or using another browser makes earlier media unreadable there); keys remain after logout on that browser profile.
- Rotation (`POST /keys/rotate`) and revocation (`POST /keys/:id/revoke`) require the account password (step-up), are audited, and never replace an ACTIVE key via plain registration. Rotation keeps the old private key in the browser so older media stay readable; revocation stops the server serving every envelope wrapped to that key.
- A later phase must add passphrase-protected key backup / recovery and device-bound keys.

### Trust model (what recipient-side encryption does and does not give you)
- **Provides**: a passive or read-only server/database compromise cannot reveal file contents or file keys; other users cannot decrypt a file or use another recipient's envelope; tampering/truncation/reordering by the server is detected.
- **Does NOT provide**:
  - *Protection from a malicious server that serves modified JavaScript* — the web app code is delivered by the same server, so it could ship code that exfiltrates keys or plaintext. Only a native/signed client can address this.
  - *Authenticated keys*: the server supplies recipients' public keys. A malicious server could substitute a key (the Secure Send dialog shows key fingerprints for out-of-band comparison; there is no automatic verification or key transparency).
  - *Sender authentication*: anyone can wrap a key to a public key, so a malicious server could inject forged media attributed to a sender.
  - *Cryptographic revocation*: revoking stops future server-mediated access only; a recipient who already decrypted can keep the file/key.
  - *Hiding metadata* (filenames, sizes, who talks to whom, timestamps).
  - Therefore this is **not "verified end-to-end encryption"** and not zero-knowledge.

### Secure Sharing Links
- **Entropy**: Opaque 256-bit random tokens generated via `crypto.randomBytes(32).toString('hex')`.
- **Passphrase Challenges**: Passphrases are salted and hashed with SHA-256 before storage. Plaintext passphrases are never written to disk or logs.
- **Key placement**: Keys never appear in link paths or query parameters. For V2 media the link secret that unwraps the file key is carried in the URL **#fragment** (not sent to servers, but present in the full link/QR). Possession of the full link (+ passphrase if set) is sufficient to view: links are bearer capabilities. Legacy links carry no key (the server supplies it).
- **Zero-Network QR Code Generation**: QR codes are generated entirely client-side via in-browser canvas/data URLs using the `qrcode` library. No URLs or tokens are dispatched to third-party QR generation APIs.

---

## 3. Authentication & Session Management

- **Password hashing**: Argon2id (m=19 MiB, t=2, p=1, unique salt). Existing bcrypt hashes still verify and are upgraded on the next successful login. Passwords: 10-128 characters, not containing the username/email name, not trivially common.
- **Sessions**: server-side `Session` rows referenced by a signed token in an **httpOnly, SameSite=Strict cookie** (`__Host-` prefix and `Secure` in production). Idle timeout 30 min, absolute lifetime 12 h (configurable). Logout, password change, account deactivation and "log out everywhere" revoke sessions server-side, so a stolen cookie stops working immediately. No refresh tokens exist (nothing to rotate). Tokens are never stored in `localStorage`/`sessionStorage`; `Authorization: Bearer` is ignored unless `ALLOW_BEARER_AUTH=true` (reserved for future non-browser clients).
- **CSRF**: every state-changing, cookie-authenticated request must carry an Origin on the allow-list (`Sec-Fetch-Site: cross-site` is refused) and the per-session synchronizer token in `X-CSRF-Token` (never stored in a cookie). Credentialed CORS is restricted to `CORS_ORIGINS` (https only in production).
- **Brute force**: 10 login attempts/min per client IP, plus per-account lockout (5 failures, then 1, 2, 4 ... 60 min back-off). Unknown, locked and inactive accounts get the same response and the same Argon2 cost (timing-oracle mitigation). Attempted e-mail addresses are not written to the audit log. Known limitation: registration reveals whether an e-mail/username is taken (no e-mail verification flow exists).
- **Client IP**: `X-Forwarded-For` is only honoured for the configured number of trusted proxies (`TRUST_PROXY_HOPS`); it is never read directly.
- **Production configuration gate**: the API refuses to start in production with a weak/placeholder `JWT_SECRET`, default database password, insecure cookie/bearer/legacy-upload switches, non-https CORS origins, or an unset proxy-hop count (`productionConfigProblems`, unit-tested).
- **Input validation**: strict regular expressions for e-mail and usernames; request bodies on key/media endpoints are validated field by field (formats, lengths, curve points, UUIDs).

---

## 4. Authorization & Access Control (IDOR / BOLA Prevention)

- **Ownership Verification**: All state-modifying media endpoints (`/media/:id/revoke`, `/media/:id/link`, and conversation media attachments) verify that `media.ownerId === requesterId`.
- **Conversation Recipient Gating**: When media is shared within a conversation, all active conversation members are automatically and atomically granted recipient permissions in `MediaRecipient`. Unauthorized users are rejected with `403 Forbidden`.
- **Atomic Concurrency Protection**:
  - Expiration checks, view count limits, and single-use link consumption are executed within serialized database transactions (`prisma.$transaction`).
  - Concurrent requests cannot race to exceed configured view limits.
- **Passphrase Brute-Force Lockout**:
  - Secure links enforce a maximum of 5 failed passphrase attempts.
  - On the 5th failure, the link is permanently transitioned to `REVOKED` status and a `SECURITY_VIOLATION` event is recorded.

---

## 5. Media Storage Security

- **Private Storage**: Encrypted files are stored outside the web root (`storage/media/`) using randomly generated UUIDs with `.enc` extensions.
- **Path Traversal Prevention**: Original filenames provided by clients are sanitized using `path.basename` and regex alphanumeric filtering before recording in metadata. Direct filesystem paths are never derived from user input.
- **Upload Constraints**: Multer file interceptor enforces a strict 100MB maximum file size limit. Empty files or unsupported encryption algorithms are rejected with `400 Bad Request`.
- **Direct Access Prevention**: Static serving of the storage directory is disabled. Media retrieval requires authenticated streaming through the authorization controller.

---

## 6. Audit Logging & Chain of Custody

The system maintains an append-only audit log tracking security-critical events:
- `USER_REGISTERED`: New account creation with IP recording.
- `USER_LOGIN` / `AUTH_LOGIN_FAILED`: Successful and failed login attempts with IP address capture.
- `USER_LOGOUT`: Session termination.
- `MEDIA_UPLOADED`: Media encrypted and stored.
- `MEDIA_VIEWED`: Decryption key and ciphertext dispatched to authorized recipient.
- `MEDIA_SHARED`: Media attached to a conversation.
- `MEDIA_REVOKED`: Manual revocation by media owner.
- `LINK_CREATED`: Secure access link issued.
- `LINK_ACCESSED` / `LINK_ACCESS_FAILED`: Link retrieval attempts and incorrect passphrase inputs.
- `SECURITY_VIOLATION`: Triggered upon exceeding failed passphrase thresholds or unauthorized access attempts.

*Audit Guarantee*: Audit logs never record plaintext media, file contents, passwords, or encryption keys.

---

## 7. Web Application Security Headers (CSP & Helmet)

API responses enforce strict HTTP security headers:
```http
Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob: data:; connect-src 'self';
X-Frame-Options: DENY
X-Content-Type-Options: nosniff
Strict-Transport-Security: max-age=31536000; includeSubDomains
Referrer-Policy: strict-origin-when-cross-origin
```

---

## 8. Browser Platform Limitations (Explicit Disclosure)

Standard web browsers cannot guarantee absolute protection against physical capture or host compromise:
- **Screenshots & Screen Recording**: Web APIs lack an OS-level `FLAG_SECURE` mechanism. Browser mitigations (right-click suppression, dynamic watermark overlays, countdown timers) deter casual exfiltration, but cannot prevent OS-level screen capture tools or hardware capture cards.
- **External Cameras**: No software solution can prevent a physical camera from recording a displayed computer monitor.
- **Malicious Browser Extensions**: Extensions with broad permissions can inspect DOM state. Users handling high-security media must use clean profiles without third-party extensions.

Maximum protection against capture and hardware extraction requires native mobile clients utilizing device integrity attestation and hardware keystores.
