# Key management

| Key | Where it lives | Notes |
|---|---|---|
| ECDH private key | IndexedDB of that browser profile, **non-extractable** `CryptoKey`; plus (encrypted) in the server-stored backup | decrypts file-key envelopes |
| ECDSA signing private key | same | signs media manifests |
| Public keys | server (`UserPublicKey`) | one ACTIVE key per user (DB-enforced partial unique index) |
| Recovery backup | server, opaque Argon2id+AES-GCM blob (`KeyBackup`, one row/user) | useless without the passphrase |
| Session cookie key | `JWT_SECRET` (server env) | rotate to log everyone out |
| Audit checkpoint signing key (Ed25519) | **off the application host** | see AUDIT_INTEGRITY.md |

**Lifecycle [T]**: *create* (first login: generated in the browser as extractable JWKs only long enough to build the backup, then re-imported non-extractable; JWK scalars are overwritten) → *register* (public keys only) → *rotate* (`POST /keys/rotate`, password step-up, old key becomes ROTATED but still decrypts its media; the new backup carries all old keys; contacts are notified and must accept the new key) → *revoke* (`POST /keys/:id/revoke`, password step-up; the server stops serving every envelope wrapped to that key; contacts are notified; sender key revoked ⇒ its signed media is refused).
**Old-media policy**: media sent to an old key stays readable as long as that private key survives (local store and/or backup). Media sent to a key that is lost with no backup is permanently unreadable; the sender must re-share (`POST /media/:id/envelopes`).
**Custody limits [P]**: keys in IndexedDB are usable by any script in the app origin (XSS) while the profile is available; they remain after logout on that profile; the backup is only as strong as the passphrase (the server, or anyone with a database copy, can attack it offline: use a long random passphrase). Multi-device keys **[N]**; hardware-backed keys need a native client **[N]**.
**Argon2id calibration**: 64 MiB / 3 passes ≈ 0.25 s on the CI-class host; raise `BACKUP_KDF` in `packages/crypto` for stronger settings (cost is paid on every backup/recovery). Link passphrases and passwords use 19 MiB / 2 passes (OWASP minimum profile).
