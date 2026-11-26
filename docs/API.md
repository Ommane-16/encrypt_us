# API reference — recipient keys & recipient-side encrypted media (V2)

Hand-written (no OpenAPI generated yet). All endpoints require `Authorization: Bearer <jwt>` unless noted. The acting user is **always** taken from the token; recipient/owner ids in bodies are validated against it, never trusted.

## Keys
| Method & path | Purpose | Notes |
|---|---|---|
| `GET /keys/me` | List my keys (all statuses) | |
| `POST /keys` `{publicKey, algorithm?}` | Register my first / post-revocation key | 409 if an ACTIVE key exists; idempotent for the same key; rejects `privateKey`/`jwk` fields; validates a 65-byte on-curve P-256 point |
| `POST /keys/rotate` `{publicKey, currentPassword}` | Replace ACTIVE key | Password step-up; old key → ROTATED (still decrypts old media); audited |
| `POST /keys/:keyId/revoke` `{currentPassword, reason?}` | Mark key compromised | Password step-up; its envelopes stop being served; 404 for other users' keys |
| `GET /keys/users/:userId/active` | Public key to encrypt to | Only users sharing a conversation with you |
| `GET /keys/conversations/:id` | Active keys of all members + `missing` | Members only |

## Media (V2)
| Method & path | Purpose |
|---|---|
| `POST /media/e2ee` (multipart: `file` = ciphertext, `metadata` = JSON) | Upload ciphertext + envelopes atomically. Metadata: `mediaId, conversationId, encryptionVersion:1, fileAlgorithm:"AES-256-GCM-CHUNKED-V1", chunkSize:1048576, filename, mimeType, plaintextSize, ciphertextSize, ciphertextSha256, policy, envelopes[]`. Rejects any key material fields. Idempotent on `mediaId`+ciphertext. |
| `POST /media/:id/envelopes` `{conversationId, envelopes[]}` | Owner adds/re-grants envelopes (new key after rotation, re-share). Identical retry = no-op; different envelope for same key = 409. |
| `GET /media/:id/meta` | Non-counting metadata (no view consumed) |
| `GET /media/:id/envelope` | **My** envelope(s) only |
| `POST /media/:id/open` | Enforces expiry/revocation/view limit atomically, counts a view, returns metadata + my envelopes + policy + `sessionId` |
| `GET /media/:id/ciphertext?session=` | Ciphertext for my live session (retry-safe, no extra view). Header `X-Ciphertext-SHA256`. |
| `POST /media/:id/revoke` `{targetUserId?}` | Owner revokes one recipient or all; envelopes marked REVOKED |
| `POST /media/:id/link` `{expirationMinutes?, maxViews?, passphrase?, linkEnvelope}` | `linkEnvelope` (`{iv, wrapped}`) required for V2 media |
| `GET /media/link/:token` | Public (rate-limited). V2 returns `linkEnvelope` and ciphertext, never a key. |

## Legacy (encryptionVersion 0)
`POST /media/upload` is **disabled** unless `ALLOW_LEGACY_UPLOADS=true`. `GET /media/:id/access` serves legacy media only (409 for V2 media); responses carry the server-held key and are flagged as not end-to-end.

## Error codes (`code` in the body)
`INCOMPLETE_UPLOAD, OWNER_ENVELOPE_REQUIRED, NO_RECIPIENTS, RECIPIENT_KEY_INACTIVE, MEDIA_ID_EXISTS, ENVELOPE_EXISTS, ENVELOPE_MISSING, LEGACY_MEDIA, E2EE_MEDIA`.
