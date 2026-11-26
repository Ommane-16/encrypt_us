# Incident response

**Contacts**: publish a security contact and `security.txt` before launch (placeholder: security@your-domain). Vulnerability reports: acknowledge within 3 business days; coordinate disclosure; credit reporters. *(Process template; no on-call or tooling is provided by this repository.)*

| Signal | Meaning | First actions |
|---|---|---|
| Log `AUDIT_INTEGRITY_FAILURE` / `/health/ready` 503 "integrity check failing" | Audit chain broken (tampering, restore error, or bug) | Freeze writes if feasible; export the log (`cli.js export`); run `verify` and `verify-checkpoints` against the off-host checkpoints to scope the rewrite; rotate DB credentials; preserve the DB snapshot |
| Event `SECURITY_VIOLATION` (link lockout) | 5 wrong passphrases on a link: link revoked | Normally no action; many across links ⇒ scan from one IP; block it |
| Burst of `AUTH_LOGIN_FAILED` / lockouts | Credential stuffing | Block IPs at the proxy; users with lockouts may be targeted: notify |
| `KEY_REVOKED` / `KEY_ROTATED` for a user | Possible device compromise | Contact the user out-of-band; contacts were notified in-app |
| Suspected server compromise | The server delivers the SPA: **assume attackers could have served malicious JS** | Take the site offline; rebuild from a known-good commit; rotate `JWT_SECRET` (logs everyone out) and DB passwords; assume users active during the window may need new keys; notify users |

**Key compromise (user)**: revoke the key (password step-up) → new key → sign out all sessions → tell contacts to re-verify. **Signing-key (audit) compromise**: publish a new public key, stop trusting the old one for new checkpoints, re-checkpoint, record the cut-over. **JWT secret leak**: rotate; all sessions end.
**Breach investigation inputs**: audit export + checkpoints, proxy/API logs, `Session` rows (ip, user-agent), DB backups. **Notification duties** depend on jurisdiction: obtain legal advice (no compliance claim is made here).
