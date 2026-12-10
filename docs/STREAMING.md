# Chunked, resumable encrypted transfer

Status: **integrated end to end and verified** on real PostgreSQL + the real NestJS API + the real browser client code (`apps/api/src/transfer/*.integration.pg.spec.ts`). The old whole-file path (Multer memory storage, `file.buffer`, `readFile`, base64 link payloads) has been **removed**.

## Flow
1. **Browser** (`E2eeClient.secureSend`): picks a `File` (a `Blob`, streamed from disk — never read whole), generates a random 256-bit FEK and a client-chosen `mediaId`, persists a *pending record* (own envelope + session id only, never the raw key) in IndexedDB.
2. `uploadBlob` (`packages/transfer`) encrypts chunk by chunk (AES-256-GCM, 1 MiB chunks, nonce = 8-byte random prefix ‖ 4-byte counter, AAD binds mediaId/index/last-flag) with a **durable, authenticated ledger** (IndexedDB) that refuses nonce reuse, and `PUT`s one *part* per chunk with its SHA-256 (`POST/GET/PUT/DELETE /api/transfer/uploads…`). Part *k* = encryption chunk *k* (part 0 also carries the nonce prefix).
3. **Server** (`TransferService`): streams each part to private storage while hashing; checks exact length + digest; acknowledges it with an `INSERT` guarded by the `(uploadId, partIndex)` primary key under `FOR SHARE` on the session row. Quota / active-upload limits are enforced under a per-user advisory lock. `complete` is claimed by a single conditional `UPDATE` (OPEN→ASSEMBLING) so exactly one instance assembles; it verifies all parts and the **digest root** (`SHA-256("encryptus-parts-v1\n<n>\n<part digests…>")`), assembles by streaming, and marks the upload COMPLETE.
4. Browser wraps the FEK for every recipient key, signs the **manifest v2** (binds `partsRoot`, sizes, recipients, sender key) and calls `POST /api/media/e2ee/finalize` (idempotent on `mediaId`). The server verifies signature + sizes + stored object, then atomically creates `Media`, policy, recipients, envelopes and marks the upload ATTACHED.
5. **Recipient** (`openAndDecrypt`): fetches own envelope, `open` (policy + view accounting), verifies the sender signature, then streams `GET /api/media/:id/ciphertext?session=…` with `Range`, decrypts + authenticates each chunk, hashes the raw parts, and **commits the sink only if the digest root equals the one the sender signed**. Any failure aborts the sink (no partial plaintext is presented). Large files can stream to disk via the File System Access API (`createFileSink`; swap file replaced only on commit).

## Properties and where they are tested
| Property | Test |
|---|---|
| Server stores ciphertext only, exact size, no plaintext slice; B decrypts, hash equal | `transfer.integration.pg.spec` "Workflow B" |
| Outsider, stolen session id, other media's session, unauthenticated, other user's upload session (IDOR) all refused | same, "unauthorised users get nothing" |
| Wrong length/digest/index, idempotent identical part, 409 conflicting part, incomplete / wrong-root complete | "upload protocol integrity" |
| Concurrent complete ⇒ one assembly; concurrent identical parts safe | same |
| Quota, max size, active-upload cap (10 concurrent creates ⇒ exactly 3) | same |
| Expiry + cleanup of rows and bytes | same |
| Two API instances on one DB + volume, parts interleaved | "no process-local state" |
| Resume after network cut (acked parts not re-sent), cancel, discard | "resume after interruption" |
| Flipped byte ⇒ `INTEGRITY_FAILED`; truncated object refused (422 `OBJECT_CORRUPT`) | "download integrity" |
| Revocation / expiry / deletion enforced on every ranged request | same |
| Range semantics (206, suffix, 416, If-Match 412) | same |
| 192 MiB disk-backed file both ways, peak RSS growth **3 MiB** (server+client in one process, Postgres excluded) | "bounded memory" |
| Secure links: download token bound to link, view limit, passphrase, revocation, media deletion | `links.integration.pg.spec` |

## Limits and honest caveats
* Storage is a **local-filesystem `BlobStore`** (`LocalBlobStore`). Multiple API instances need a **shared durable volume** (NFS/EFS/CSI). An S3-compatible store only has to implement the `BlobStore` interface (multipart upload for `assemble`, ranged GET for `openRange`) — **not implemented**.
* Assembly copies parts into one object (2× temporary disk, one extra sequential pass). Fine for ≤ 5 GiB defaults; an S3 multipart store would avoid it.
* Resume needs the same `File` (name, size, lastModified) and the same browser profile (IndexedDB ledger + pending record). A different device cannot resume.
* Browser memory: uploads/downloads are bounded; **in-browser preview** decrypts into a Blob (capped at 256 MiB). Larger files require "Save decrypted file", which needs the File System Access API (Chromium). Firefox/Safari fall back to in-memory Blobs only. **Real-browser memory was not measured in this session** (no Chromium available here).
* Secure links (no account) carry no sender signature; integrity there rests on the FEK from the URL fragment (AEAD) plus the digest root the server reports.
* Per-part throttle is 3000 requests/min/IP; behind one NAT many users share a bucket.
