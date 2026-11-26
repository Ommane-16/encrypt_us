# Privacy: data inventory, retention, behaviour  *(engineering description, not legal advice or a compliance claim; GDPR / India DPDP assessment required before launch)*

| Data | Why | Where | Visible to server operator? | Retention (default) |
|---|---|---|---|---|
| Name, username, e-mail | account | `User` | yes | until account deletion/pseudonymisation |
| Password | login | `User.passwordHash` (Argon2id) | hash only | same |
| Public keys, key-change history | encryption/verification | `UserPublicKey` | yes (public) | same |
| Encrypted key backup | recovery | `KeyBackup` | opaque blob | until replaced/deleted |
| Messages (text) | messaging | `Message` | **yes, plaintext (not E2EE)** | until deleted |
| Media | sharing | disk, ciphertext | no (content); yes (name, type, size, timing, parties) | until expiry/deletion |
| Sessions (IP, user agent, times) | security | `Session` | yes | revoked sessions should be purged by a job **[N]** |
| Audit events (ids, IPs, event types) | security/forensics | `AuditLog` | yes | append-only; retention policy must be set by the operator |
| Camera / location | **not collected** | n/a | n/a | n/a (never requested silently; permission-gated features are not implemented) |

**Account deletion [P]**: deactivation (`POST /auth/deactivate`) revokes all sessions and blocks login. Hard deletion is intentionally blocked by audit-log references; erasure requires pseudonymising the `User` row (name/e-mail) while keeping the opaque id: **no tooling exists yet [N]**. **Device removal**: end sessions (`DELETE /auth/sessions/:id`); local keys stay in that browser until site data is cleared. **Media deletion**: expiry/revocation stop access; physical deletion job **[N]**. **Backups** retain deleted data until `RETENTION_DAYS`.
**Browser**: no third-party requests (fonts removed), `Referrer-Policy: no-referrer`, `Permissions-Policy` disables camera/microphone/geolocation. Terms of service and privacy notice text: **placeholders, need legal review**.
