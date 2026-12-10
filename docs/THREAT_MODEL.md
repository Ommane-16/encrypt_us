# Threat Model

## 1. Goal
The primary security goal is to ensure that a sender controls exactly who can view their confidential media, while preventing unauthorized extraction, forwarding, or persistent storage of the plaintext media by anyone (including the authorized recipient and the server infrastructure).

## 2. Threat Actors
- **Unauthorized Third Parties**: Attempting to intercept data in transit or access the server.
- **Malicious/Compromised Infrastructure (Server)**: A compromised backend attempting to decrypt user media.
- **Malicious Recipient**: An authorized user attempting to save, screenshot, screen-record, forward, or photograph the media using another device.
- **Compromised Recipient Device**: Malware on the recipient's device attempting to extract keys or decrypted media from memory.

## 3. Threats and Mitigations

| Threat | Likelihood | Impact | Mitigation | Residual Risk |
|---|---|---|---|---|
| **Stolen Access Link** | High | High | Links are bearer capabilities: V2 links need the URL #fragment secret (+ optional passphrase, expiry, view limit, revocation). They are NOT bound to a user or device. Direct (in-app) access *is* bound to the authenticated recipient and their private key. | High for links; Low for direct access |
| **Server / DB compromise (read-only)** | Medium | Critical | V2 media: server stores ciphertext + per-recipient wrapped keys only and cannot unwrap them. Legacy server-key media can no longer be opened (code removed). | Low (V2) / Critical (legacy) |
| **Malicious / actively compromised server** | Low-Medium | Critical | Not prevented for the web client: the server delivers the JS (can exfiltrate keys/plaintext), can substitute public keys, inject forged media, withhold or replay data. Tampering with ciphertext/envelopes is detected. Mitigation requires a native signed client, key verification/transparency and sender signatures. | **High** |
| **Browser private-key theft (XSS, malicious extension)** | Medium | Critical | Key is non-extractable and never serialised, but usable by same-origin script. CSP/Helmet reduce XSS; no key passphrase yet. | Medium-High |
| **Lost browser key / cleared site data** | High | Medium | Explicit password-confirmed rotation; earlier media unreadable until re-shared. No recovery yet. | Accepted (availability) |
| **Network Interception** | Low | High | TLS for transport; V2 payloads are additionally encrypted client-side. | Very Low |
| **Database Compromise** | Medium | High | PII is minimized. Metadata is stored, but media content and private keys are never stored in plaintext on the backend. | Low |
| **Malicious Recipient (Screenshot/Recording)** | High | High | OS-level protections (`FLAG_SECURE` on Android, capture detection on iOS). Event logging and immediate obscuring of content. | Medium (OS bypasses possible on rooted/jailbroken devices) |
| **External Camera Photography** | High | High | Dynamic watermarking (User ID, IP, Timestamp, Session ID) moving across the screen. Optional camera-permission requirement for environment verification. | High (Physical circumvention cannot be completely prevented in software) |
| **Compromised Device (Malware)** | Medium | Critical | Device Integrity checks (SafetyNet/Play Integrity on Android, DeviceCheck/AppAttest on iOS). Hardware-backed keystores. | Medium |
| **Replay Attack / Token Theft** | Medium | High | Short-lived session tokens bound to the device. One-time viewing policies enforced by the backend. | Low |
| **Forwarded media / other user reads it** | High | High | Each recipient has an independent envelope bound to media id, recipient id and key id; another user's private key cannot unwrap it. A recipient can still re-share content they have decrypted. | Low (cryptographic) / High (human) |

## 4. Known Limitations
**No software-only solution can guarantee that a recipient who can see visual content cannot reproduce it using another physical camera or recording device.** 

This system combines encryption, authorization, device security, screenshot/recording defenses, camera-permission gating, dynamic watermarking, revocation, and auditing to reduce the risk as far as the underlying operating systems and hardware permit.
| **Session theft / CSRF** | Medium | High | httpOnly+SameSite=Strict cookies, server-side revocation, idle/absolute expiry, CSRF token + Origin allow-list (tested over HTTP and in Chromium) | Low-Medium (XSS in the app origin remains the main residual) |
| **Link passphrase brute force** | Medium | Medium | Argon2id; atomic lockout at 5 failures with permanent revocation; per-IP throttle (tested on PostgreSQL under concurrency) | Low |
| **Audit log tampering** | Low-Medium | High | DB hash chain + append-only triggers + least-privilege roles + externally stored signed checkpoints | Low-Medium: a DB superuser can rewrite the chain; only external checkpoints detect it; tail after last checkpoint is unanchored |
| **Account takeover by credential stuffing** | Medium | High | per-IP throttle, per-account lockout with back-off, constant-cost responses; **TOTP MFA available (optional, not enforced)**; no passkeys | Medium |
| **Resource exhaustion by large uploads** | Medium | Medium | streamed parts (bounded memory), per-user size/quota/active-upload limits under a DB advisory lock, session TTL + cleanup, per-route throttles, proxy body limit ≈4 MiB | Low–Medium: disk exhaustion on the transfer volume is bounded by quotas × users; throttle is per IP |


---
## V6 additions
| Threat | Status after V6 | Notes |
|---|---|---|
| Memory exhaustion by large uploads/downloads (DoS) | **Mitigated (server, Node-verified)** | Streaming end to end; 192 MiB at +3 MiB RSS. Browser-side memory not measured; in-browser preview capped at 256 MiB |
| Truncation/reorder/splice of stored ciphertext | Mitigated, **verified for streaming and buffered paths** | `isLast` + index + mediaId in AAD; streaming consumer must discard output on any error |
| Nonce reuse on resumed upload | Mitigated in library (plaintext-digest ledger → `NONCE_REUSE_RISK`) | Requires the client to persist the ledger; no resume protocol yet |
| First-contact key substitution by server | **Open** (TOFU only) | Merkle-log primitives ready; integration + witnessing needed; does not help against malicious JS |
| Split-view key history | **Open** | needs head gossip/witness |
| Cross-tenant access | **Not applicable yet / unmitigated**: no tenant model in code | Priority 3 |
| Account takeover (password-only) | **Reduced** | TOTP MFA exists (opt-in, encrypted secret, replay-protected, lockout); passkeys not implemented; MFA is not mandatory |
| Compromised / malicious server-delivered JS | **Open, inherent to the web delivery model** | CSP (no inline script) reduces XSS only; mitigations to evaluate: signed extension/native client, SRI + reproducible builds with independent verifiers |
| DB administrator rewrites audit log | Detected only if external checkpoints exist and signing key is off the DB host | Not "tamper-proof" |
| Screenshots, cameras, OS recording, copying of viewed content | **Not preventable in a browser.** Watermark/timers/context-menu suppression are deterrents and forensic aids only | Earlier table rows that mention `FLAG_SECURE`/capture detection apply to future native clients, not the web app |


## V9 additions
| Threat | Mitigation | Residual |
|---|---|---|
| Server reads chat text | E2EE messages: per-message AES-256-GCM key wrapped per recipient key, signed manifest, plaintext refused, `content` NULL by constraint | no forward secrecy; metadata (who/when/size bucket/read/presence) visible |
| Malicious server alters, moves, re-attributes or replays a message | manifest signature + AAD + context-bound envelopes; client verifies before decrypt (10 tamper cases tested) | first-contact key substitution (no transparency); server-controlled group membership (future messages only) |
| Cross-site WebSocket hijacking | Origin allow-list + httpOnly cookie, no header/URL tokens | |
| Subscribing to other people's events | no client subscriptions; membership checked at delivery; sessions re-validated every 30 s | event metadata (ids/timestamps) visible to members |
| Cross-tenant access (org IDOR) | every org route resolves membership first (404 to non-members); resources scoped by org id; cross-tenant id swaps tested | classification label not in signed manifest |
| Offboarded member keeps access | removal revokes conversation membership, media recipients and wrapped keys; live sessions die immediately | content they already decrypted/copied |
| Invitation hijack via unverified email | acceptance requires verified email | mail account compromise |
| Reset-link / verification-link leakage | token in URL fragment, SHA-256 at rest, single use, short TTL, newest wins; reset never touches E2EE keys and does not bypass MFA | mailbox compromise |
| MFA brute force / replay | per-step replay protection, lockout, 5-min challenge token, recovery codes single-use and hashed | |
| Admin abuse | role re-read from DB every request; self-deactivation refused; every mutation audited in the hash chain; responses contain no messages/filenames/ciphertext/keys (tested) | a DB administrator can still alter rows; chain verification is database-level only |
