# Cryptographic design

Status legend used across the docs: **[T]** implemented and tested · **[I]** implemented, not fully tested · **[P]** partial · **[N]** planned · **[X]** not supported.
Source of truth: `packages/crypto/src/index.ts` (28 original tests; streaming/resume/transparency modules add 44 more in `packages/crypto/test`, plus 9 browser checks). Only Web Crypto primitives (plus Argon2id via `hash-wasm`) are used; nothing is hand-rolled.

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
The sender signs a canonical manifest (ECDSA-P256-SHA256, IEEE-P1363): `mediaId, conversationId, senderId, senderKeyId, partsRoot (manifest v2), plaintextSize, filename, mimeType, signedAt, recipients (sorted userId:keyId)`. The server verifies before storing (defence in depth, signedAt within ±10 min); **clients verify independently** and additionally require that the manifest matches what they actually downloaded (hash, size, name, type), names the viewer as a recipient, and that the sender key is not revoked. Any failure blocks display. Manifest **v2** binds `partsRoot` = SHA-256("encryptus-parts-v1\n<n>\n<per-part SHA-256 list>") instead of a whole-file hash (WebCrypto cannot hash incrementally, and parts are what the server and client can verify in bounded memory). v1 (`ciphertextSha256`) manifests still verify for old rows. The client hashes the raw parts while streaming and commits output only if the root equals the signed one, so ciphertext tampering is caught at the end of the download; AEAD additionally authenticates every chunk as it is decrypted; AEAD remains as defence in depth (tested in isolation with the signature stripped).

## 5. Contact verification **[T]**
Safety number = 12 groups of 5 digits from SHA-512(`encryptus-safety-v1|` sorted `userId|fingerprint` pairs); symmetric, changes if any key changes. QR payload = the same canonical pair string. Pinning (trust on first use) per contact on each device; a different key later yields `KEY_CHANGED` and **blocks** sending and viewing until the user accepts it, which resets verification to "unverified". Camera QR scanning **[X]** (display + paste only).

## 6. Key backup and recovery **[T]**
Backup = JSON `{v, kdf:{argon2id,m=64 MiB,t=3,p=1,salt}, iv, ct}`; AES-256-GCM over the private-key JWKs, AAD binds user id and KDF parameters. Passphrase ≥ 12 characters, NFKC-normalised. On open, KDF parameters are bounded (a malicious server cannot force huge work or weaker parameters), and restored keys are proven to match the server's public keys by a sign/verify and wrap/unwrap self-test before use. Measured: ~250 ms (Node). The server stores only the opaque blob (strict shape validation rejects stray fields such as raw keys). Details: KEY_MANAGEMENT.md, RECOVERY_GUIDE.md.

## 7. Trust assumptions and what is NOT provided
- **Provides**: a read-only compromise of the server/database cannot reveal file contents or file keys; other users cannot decrypt a file; tampering, truncation, reordering, wrong-recipient and envelope-substitution are detected; senders are authenticated; contact key substitution after first contact is detected.
- **Does not provide**: protection from a server that serves **modified JavaScript** (the web app is delivered by the server; only a native/signed client fixes this); protection from key substitution at **first contact** unless users verify safety numbers; key transparency **[N]**; cryptographic revocation (a recipient who already decrypted keeps the content); metadata hiding; protection from XSS/malicious extensions using the in-browser keys; protection from screenshots/cameras. **Therefore this is not "verified end-to-end encryption" and not zero-knowledge.**
- Text messages are **not** end-to-end encrypted **[X]** (stored server-side; the UI says so).
- Secure links are bearer capabilities: the key-wrapping secret is in the URL fragment (never sent to the server), but anyone holding the full link (and passphrase, if set) can view within the limits.

## 8. Streaming layer (V6) **[T]**
Same V1 wire format; `createEncryptStream`/`createDecryptStream` process one chunk at a time. Rules and tests: STREAMING.md. Added guarantees: plaintext is released only after its chunk verifies; resume re-seals only byte-identical chunks (ledger-enforced, `NONCE_REUSE_RISK`). Caveat: a streaming consumer observes authentic earlier chunks before a truncation is detected at the end, so errors must invalidate the whole output.

## 9. Key-transparency primitives (V6) **[T] primitives / [N] integration**
RFC 9162 Merkle tree (RFC 6962 hashing), inclusion/consistency verification, ECDSA-P256 signed tree heads, key-binding leaf encoding. Rules, limits and integration plan: KEY_TRANSPARENCY.md.

## 10. Resume ledger and durable store (V7/V7b) **[T]**
Mandatory HMAC-chained ledger (`resume.ts`, key = HKDF(FEK,'encryptus-resume-ledger-v1')) and `IndexedDbLedgerStore` (`idb-ledger.ts`); see STREAMING.md. Backup/recovery (section 6) uses Argon2id via `hash-wasm`; in V6–V7b it was only run against a PBKDF2 stand-in, so **the real Argon2id recovery path is unverified in those sessions**.


## Messages (V9)
Text messages reuse the file primitives: per-message random key (AES-256-GCM, 96-bit random IV, 64-byte padding buckets, AAD `encryptus-msg-v1|conversation|message|sender|senderKey`), the same ECDH-P256+HKDF-SHA256+AES-256-GCM envelope per recipient key (context = messageId|recipient|key), and an ECDSA-P256 signature over a canonical message manifest (domain-separated from media manifests). Full protocol, behaviours and limits (no forward secrecy, server-visible metadata, no signed roster): MESSAGING.md. Account MFA uses RFC 6238 TOTP (HMAC-SHA1); the secret is stored AES-256-GCM-encrypted under `MFA_ENCRYPTION_KEY`; this is separate from, and does not protect, E2EE keys.
