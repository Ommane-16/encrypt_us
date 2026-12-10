# Key transparency (primitives only; NOT active in the application)

Status: **cryptographic primitives implemented and tested [T]; server log, client integration, monitoring/witnessing [N].**

## Problem
`UserPublicKey` rows are served by the same server that serves the web client. At first contact a client has only the server's word for "Bob's key", and TOFU pinning (existing, [T]) detects later changes but not a substitution at first contact or consistent per-viewer lies. Safety-number verification fixes this only for users who actually compare numbers.

## Design
An append-only Merkle log of *key bindings* (RFC 9162 §2.1 tree, RFC 6962 hashing: `0x00` leaf / `0x01` node prefix, SHA-256):
- **Leaf** = `keyBindingBytes({userId, keyId, version, ecdhPublicKey, signingPublicKey, fingerprint, status, recordedAt})`. Revocation/rotation are *new* entries; nothing is edited.
- **Signed tree head (STH)** = ECDSA-P256 signature over `(logId, size, rootHash, timestamp)` by a log key held OFF the application database host.
- **Client rules** (`verifyHeadUpdate`, `verifyKeyBindingIncluded`): accept a key only with an inclusion proof against an STH whose signature verifies; accept a new STH only if it is for the expected log, never smaller than the trusted head, equal-size ⇒ equal-root, and consistent with the trusted head via a consistency proof. Persist the trusted head per device.

## What the tests prove (`packages/crypto/test/transparency.test.ts`, 11 tests)
- Tree roots for 1–8 leaves equal the published RFC 6962/CT reference vectors; roots equal an independent naive computation for sizes 0–70.
- Inclusion: every leaf in every tree of size 1–33 verifies; wrong leaf/index/root, modified, missing or extra proof elements are rejected; interior nodes cannot pose as leaves.
- Consistency: every (old,new) pair up to size 24 verifies; a forked history (same prefix size, different content) cannot be proven consistent; tampered proofs/swapped roots rejected.
- Heads: bad signature, wrong log, rollback, same-size/different-root (split view), and inconsistent forks are each rejected with a distinct reason.
- **Property of the standard**: an inclusion proof does not bind the exact tree size (only path shape); size is bound by the signed head. Always verify the head first.

## Limitations (explicit)
1. **Not integrated.** No log service, no DB tables, no endpoints, no UI. Until integrated, none of this protects anyone.
2. **Split view needs witnesses.** A malicious log can show different (internally consistent) logs to different clients. Detection requires clients/third parties to compare STHs (gossip, an independent witness, or pinning the head in an out-of-band channel). Not built.
3. **First use of a log head is TOFU** (`trusted == null`). Ship the log public key and logId with the signed client, not via the same channel as the JS.
4. **Does not defeat a malicious server delivering modified JavaScript** — the verifier is that JavaScript. Needs a signed native/extension client (see Priority 6 notes in THREAT_MODEL.md).
5. The reference proof generators recompute subtree hashes in O(n); a production log needs a node store/cache.
6. Log key rotation, STH freshness (max age) and monitor APIs are unspecified.

## Integration plan (next)
Server: `KeyLogEntry(index, leafHash, bindingJson)` + `TreeHead` tables, append in the same transaction as key registration/rotation/revocation (serialised, single writer); endpoints `GET /keys/:userId?proof=1`, `GET /log/head`, `GET /log/consistency?old=&new=`; STH signing by a separate service/HSM-backed key. Client: persist trusted head in IndexedDB; block display/sending on any `TransparencyFailure`; show "logged / not logged" state next to the safety number. Then add a monitor that watches a user's own bindings and alerts on unexpected keys.
