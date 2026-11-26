# Cryptographic design

Status legend used across the docs: **[T]** implemented and tested · **[I]** implemented, not fully tested · **[P]** partial · **[N]** planned · **[X]** not supported.
Source of truth: `packages/crypto/src/index.ts` (28 tests). Only Web Crypto primitives (plus Argon2id via `hash-wasm`) are used; nothing is hand-rolled.

## 1. Media encryption **[T]**
- File key (FEK): 256 random bits per file. Cipher: AES-256-GCM, 1 MiB plaintext chunks.
- Ciphertext layout: `8-byte random nonce prefix || chunk_0 || ... || chunk_n`, each chunk = ciphertext + 16-byte tag.
- Nonce for chunk *i* = prefix ‖ 32-bit big-endian counter. FEK and prefix are fresh per file, so a (key, nonce) pair is never reused; at most 2^32-1 chunks are allowed.
- AAD per chunk = `mediaId | index | isLast(0/1)`. This binds each chunk to its file and position and authenticates the end marker: reordering, duplication, truncation (even at a chunk boundary), trailing bytes and splicing between files all fail authentication.
- The server checks exact ciphertext length (`8 + plaintext + 16·ceil(plaintext/1 MiB)`) and the client-declared SHA-256 before storing (incomplete-upload detection). It cannot read the content.

## 2. Recipient envelopes **[T]**
Per recipient: ephemeral ECDH P-256 key × recipient public key → HKDF-SHA256 (random 32-byte salt, info `encryptus-fek-wrap-v1`) → AES-256-GCM wrapping the FEK. AAD = `encryptus-envelope-v1|mediaId|recipientUserId|recipientKeyId`. Consequences: an envelope cannot be moved to another media, recipient or key; two recipients never share envelope bytes; the ephemeral private key is never persisted. Algorithm and version strings are validated strictly on the server and the client; off-curve points and malformed lengths are rejected.

## 3. Identity bundle and key separation **[T]**
Each user has an ECDH key (key agreement only) and a **separate** ECDSA P-256 key (signatures only). Bundle fingerprint = SHA-256(`encryptus-key-bundle-v1` ‖ 0x00 ‖ ecdh ‖ signing); computed locally by clients and by the server, cross-checked by tests. Legacy keys (format 1, ECDH only) can decrypt but cannot send new media.

## 4. Sender authentication **[T]**
The sender signs a canonical manifest (ECDSA-P256-SHA256, IEEE-P1363): `mediaId, conversationId, senderId, senderKeyId, ciphertextSha256, plaintextSize, filename, mimeType, signedAt, recipients (sorted userId:keyId)`. The server verifies before storing (defence in depth, signedAt within ±10 min); **clients verify independently** and additionally require that the manifest matches what they actually downloaded (hash, size, name, type), names the viewer as a recipient, and that the sender key is not revoked. Any failure blocks display. Because the signature covers the ciphertext hash, ciphertext tampering is caught before AEAD decryption even runs; AEAD remains as defence in depth (tested in isolation with the signature stripped).

## 5. Contact verification **[T]**
Safety number = 12 groups of 5 digits from SHA-512(`encryptus-safety-v1|` sorted `userId|fingerprint` pairs); symmetric, changes if any key changes. QR payload = the same canonical pair string. Pinning (trust on first use) per contact on each device; a different key later yields `KEY_CHANGED` and **blocks** sending and viewing until the user accepts it, which resets verification to "unverified". Camera QR scanning **[X]** (display + paste only).

## 6. Key backup and recovery **[T]**
Backup = JSON `{v, kdf:{argon2id,m=64 MiB,t=3,p=1,salt}, iv, ct}`; AES-256-GCM over the private-key JWKs, AAD binds user id and KDF parameters. Passphrase ≥ 12 characters, NFKC-normalised. On open, KDF parameters are bounded (a malicious server cannot force huge work or weaker parameters), and restored keys are proven to match the server's public keys by a sign/verify and wrap/unwrap self-test before use. Measured: ~250 ms (Node). The server stores only the opaque blob (strict shape validation rejects stray fields such as raw keys). Details: KEY_MANAGEMENT.md, RECOVERY_GUIDE.md.

## 7. Trust assumptions and what is NOT provided
- **Provides**: a read-only compromise of the server/database cannot reveal file contents or file keys; other users cannot decrypt a file; tampering, truncation, reordering, wrong-recipient and envelope-substitution are detected; senders are authenticated; contact key substitution after first contact is detected.
- **Does not provide**: protection from a server that serves **modified JavaScript** (the web app is delivered by the server; only a native/signed client fixes this); protection from key substitution at **first contact** unless users verify safety numbers; key transparency **[N]**; cryptographic revocation (a recipient who already decrypted keeps the content); metadata hiding; protection from XSS/malicious extensions using the in-browser keys; protection from screenshots/cameras. **Therefore this is not "verified end-to-end encryption" and not zero-knowledge.**
- Text messages are **not** end-to-end encrypted **[X]** (stored server-side; the UI says so).
- Secure links are bearer capabilities: the key-wrapping secret is in the URL fragment (never sent to the server), but anyone holding the full link (and passphrase, if set) can view within the limits.
