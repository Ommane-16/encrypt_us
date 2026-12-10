# End-to-end encrypted messaging

Status: **implemented and verified on the real stack** (`apps/api/src/conversations/messages.integration.pg.spec.ts`, 10 tests; `packages/crypto/test/message.test.ts`, 6 tests; WebSocket: `apps/api/src/realtime/realtime.integration.pg.spec.ts`, 7 tests). Not verified in a real browser.

## Protocol (no new cryptography)
A message is a tiny "file" protected with the primitives already used for media (`packages/crypto/src/message.ts`):
1. Sender fetches every current member's **active** public key bundle (`GET /keys/conversations/:id`) and checks key pinning (changed key ⇒ send blocked until the user reviews it).
2. Fresh random 256-bit **message key**; plaintext is padded to a multiple of 64 bytes (length hiding) and encrypted with **AES-256-GCM**, random 96-bit IV, AAD = `encryptus-msg-v1|conversationId|messageId|senderId|senderKeyId`.
3. The message key is wrapped to **each recipient key** (and the sender's own) with the existing ECDH-P256 + HKDF-SHA256 + AES-256-GCM envelope; envelope context = `messageId|recipientId|keyId`.
4. The sender signs a canonical **manifest** (`messageId, conversationId, senderId, senderKeyId, SHA-256(ciphertext), signedAt, replyToId, sorted recipient key list`) with the ECDSA-P256 signing key.
5. `POST /conversations/:id/messages {type:"SECURE_TEXT", message:{id, ciphertext, iv, senderKeyId, signedAt, signature, replyToId, envelopes[]}}`. The server checks membership **first**, then structure, that **every current member has an envelope on an active key** (else 409 `MEMBERS_CHANGED`, the client re-fetches and re-encrypts, up to 3 tries), that the sender key is the sender's active format-2 key, and the signature. It stores ciphertext + envelopes; plaintext `TEXT` is refused (`PLAINTEXT_DISABLED`), and the `content` column is NULL for every encrypted message (DB CHECK constraint).
6. Recipient `GET /conversations/:id/messages` receives **only its own envelopes** plus the sender's key bundle, then locally: verifies the bundle fingerprint and manifest signature, that the manifest describes exactly this message (ids, sender, ciphertext hash, own recipient entry), applies key pinning (`SELF / VERIFIED / UNVERIFIED / PREVIOUS_KEY`, `KEY_CHANGED` blocks), unwraps and decrypts. Any failure is an explicit error shown in the UI, never silent plaintext.

## Behaviours
* **History for new members:** a member added later has no envelope for earlier messages and cannot read them (tested). **Removed members** lose REST access immediately and stop receiving events.
* **Read/unread:** server-side `lastReadAt` per member (metadata; the server knows who read which conversation when).
* **Search:** the server cannot search ciphertext. `searchMessages` fetches, decrypts and matches **in the browser** (default scan: last 1000 messages). Only messages this device can decrypt are searchable.
* **Deletion:** the sender can delete; ciphertext, IV, signature, manifest and all wrapped keys are erased. This cannot erase what recipients already decrypted or copied.
* **Real-time:** `/api/ws` (see below). Events carry ids/timestamps only. After any (re)connect the client calls `GET …/messages?after=<last id>` to resynchronise, oldest first, without duplicates (tested).

## WebSocket security
Handshake requires an allow-listed `Origin` (blocks cross-site WebSocket hijacking) and the httpOnly session cookie (same session validation as REST; no tokens in headers/URLs). Authorization is evaluated **at delivery time** from current conversation membership; there is no client-driven subscription. Sessions are re-validated every 30 s (revoked/deactivated ⇒ close 4401). Frames ≤ 4 KiB, 30 frames/10 s, only `ping` and `read`. With `REDIS_URL`, events and presence fan out across API instances (tested with two instances); without Redis, a single instance.

## Limits (honest)
* **No forward secrecy / post-compromise security** (no ratchet): a stolen long-term private key decrypts every message wrapped to it. The private key is a non-extractable WebCrypto key, but a compromised device or malicious frontend code can still use it.
* **Metadata is visible to the server:** who talks to whom, when, message sizes (bucketed to 64 bytes), read times, presence among conversation peers.
* **Authenticity depends on key verification:** until users compare safety numbers (`verifyContact`), senders show as *unverified* (TOFU pinning). A server could still present a substituted *new* member key at first contact; key transparency is **not** integrated (see KEY_TRANSPARENCY.md).
* Group membership changes are not authenticated by members (no signed group state); the server controls who is a member. A malicious server can add a member who then receives **future** messages (not past ones). Clients show the member list; there is no cryptographic roster.
* No message editing; no edit/reaction/typing indicators; attachments use the encrypted-file flow (`SECURE_MEDIA`).
