# Recovery guide (user-facing behaviour)

1. **New browser or cleared site data**: after signing in, the app says "This browser does not hold your secure key". Choose **Restore from my recovery backup**, enter the recovery passphrase. Wrong passphrase ⇒ refused, nothing changes. A backup that does not match your current server key (stale or tampered) is refused (`BACKUP_MISMATCH`). **[T — two/three independent browser contexts in Chromium]**
2. **Passphrase remembered, want a fresh key** (e.g. device lost): choose *Create a new key*; needs account password + passphrase; old keys are carried into the new backup so old media stay readable; contacts are told your key changed.
3. **Passphrase lost**: *Start fresh*. This is explicit and destructive: media sent to your old keys becomes **permanently unreadable**; senders must re-share. The system never silently generates a replacement key. The server cannot recover anything (it has no key and no passphrase).
4. **Lost device (stolen laptop)**: sign in elsewhere → *Settings/Sessions* (API: `DELETE /auth/sessions/:id`, `POST /auth/logout-all`) → revoke the key (`POST /keys/:id/revoke`) so the server stops serving envelopes for it, then create a new key. Content the thief already decrypted cannot be recalled.
5. **Forgot account password**: password reset is **not implemented [N]**.
6. **What an attacker with only the server database gets**: wrapped keys and encrypted backups. Offline guessing of the recovery passphrase is the risk; use 5+ random words.
