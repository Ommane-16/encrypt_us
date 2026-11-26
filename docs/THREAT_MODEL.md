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
| **Server / DB compromise (read-only)** | Medium | Critical | V2 media: server stores ciphertext + per-recipient wrapped keys only and cannot unwrap them. Legacy media: server holds the key, so it IS readable. | Low (V2) / Critical (legacy) |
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
| **Account takeover by credential stuffing** | Medium | High | per-IP throttle, per-account lockout with back-off, constant-cost responses; no MFA yet | Medium |
| **Resource exhaustion by large uploads** | Medium | Medium | 100 MB cap, per-route throttles; uploads buffered in memory (~5x) | Medium: no streaming; operator must cap concurrency |

