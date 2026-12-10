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
| `POST /transfer/uploads` `{plaintextSize}` → session; `GET /transfer/uploads/:id`; `PUT /transfer/uploads/:id/parts/:k` (raw bytes, `X-Part-SHA256`); `POST /transfer/uploads/:id/complete` `{partsRoot}`; `DELETE /transfer/uploads/:id` | Resumable chunked ciphertext upload (owner-only; others get 404). See STREAMING.md. |
| `POST /media/e2ee/finalize` | Link a COMPLETED upload to a media record + envelopes + manifest-v2 signature. Metadata: `mediaId, conversationId, uploadId, encryptionVersion:1, fileAlgorithm, chunkSize:1048576, filename, mimeType, plaintextSize, ciphertextSize, partsRoot, senderKeyId, signedAt, signature, policy, envelopes[]`. Rejects key-material fields and `ciphertextSha256`. Idempotent on `mediaId`. |
| `POST /media/:id/envelopes` `{conversationId, envelopes[]}` | Owner adds/re-grants envelopes (new key after rotation, re-share). Identical retry = no-op; different envelope for same key = 409. |
| `GET /media/:id/meta` | Non-counting metadata (no view consumed) |
| `GET /media/:id/envelope` | **My** envelope(s) only |
| `POST /media/:id/open` | Enforces expiry/revocation/view limit atomically, counts a view, returns metadata + my envelopes + policy + `sessionId` |
| `GET /media/:id/ciphertext?session=` | Ciphertext for my live session (retry-safe, no extra view). Header `X-Ciphertext-SHA256`. |
| `POST /media/:id/revoke` `{targetUserId?}` | Owner revokes one recipient or all; envelopes marked REVOKED |
| `POST /media/:id/link` `{expirationMinutes?, maxViews?, passphrase?, linkEnvelope}` | `linkEnvelope` (`{iv, wrapped}`) required for V2 media |
| `GET /media/link/:token` | Public (rate-limited). V2 returns `linkEnvelope` and ciphertext, never a key. |

## Legacy (encryptionVersion 0)
The legacy server-key endpoints (`POST /media/upload`, `POST /media/e2ee` multipart, `GET /media/:id/access`) and the buffered ciphertext/base64-link responses have been **removed**; ciphertext is only served as ranges: `GET /media/:id/ciphertext?session=` (Range, If-Match) and `GET /media/link/:token/ciphertext?dl=` (HMAC download token issued by `GET /media/link/:token`).

## Error codes (`code` in the body)
`INCOMPLETE_UPLOAD, OWNER_ENVELOPE_REQUIRED, NO_RECIPIENTS, RECIPIENT_KEY_INACTIVE, MEDIA_ID_EXISTS, ENVELOPE_EXISTS, ENVELOPE_MISSING, LEGACY_MEDIA, E2EE_MEDIA`.

## Administrator API (`/api/admin/*`, requires `User.role = 'ADMIN'`, cookie session + CSRF)
`GET overview` · `GET health` · `GET users?search&limit&cursor` · `PATCH users/:id/status {isActive}` (revokes sessions on deactivation; refuses self) · `POST users/:id/revoke-sessions` · `GET organizations` · `GET audit?type&userId&beforeSeq&limit` · `POST audit/verify` (database-level chain verification only). Grant the role out of band (`UPDATE "User" SET role='ADMIN' …`); it cannot be set through any public endpoint.
