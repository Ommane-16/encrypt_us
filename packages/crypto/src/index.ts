/**
 * Envelope encryption built only on Web Crypto (no custom primitives).
 *  - File content: AES-256-GCM, random 256-bit FEK, chunked with per-chunk nonce + AAD.
 *  - FEK distribution: ephemeral-static ECDH (P-256) -> HKDF-SHA256 -> AES-256-GCM key wrap,
 *    one wrapped copy per recipient public key. The server never sees an unwrapped FEK.
 */
const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
export const CHUNK_SIZE = 1024 * 1024; // 1 MiB plaintext per chunk
const TAG = 16;
export const TAG_SIZE = TAG;
export const NONCE_PREFIX_SIZE = 8;
export const ENVELOPE_VERSION = 1;
export const FILE_ALGORITHM = 'AES-256-GCM-CHUNKED-V1';
export const WRAP_ALGORITHM = 'ECDH-P256+HKDF-SHA256+AES-256-GCM';
export const KEY_ALGORITHM = 'ECDH-P256';
export const MAX_CHUNKS = 2 ** 32 - 1;

/** Context string bound (as AAD) to every FEK envelope: prevents moving an envelope to another media/recipient/key. */
export function envelopeContext(mediaId: string, recipientId: string, recipientKeyId: string): string {
  for (const part of [mediaId, recipientId, recipientKeyId]) {
    if (!part || part.includes('|')) throw new Error('invalid envelope context');
  }
  return `encryptus-envelope-v${ENVELOPE_VERSION}|${mediaId}|${recipientId}|${recipientKeyId}`;
}

/** Exact ciphertext length produced by encryptFile for a given plaintext length (used for upload-completeness checks). */
export function expectedCiphertextSize(plaintextLength: number): number {
  const n = Math.max(1, Math.ceil(plaintextLength / CHUNK_SIZE));
  return 8 + plaintextLength + n * TAG;
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  const d = new Uint8Array(await subtle.digest('SHA-256', bs(data)));
  return Array.from(d, (x) => x.toString(16).padStart(2, '0')).join('');
}

export const b64 = (u: Uint8Array): string => {
  let bin = '';
  for (let i = 0; i < u.length; i += 0x8000) bin += String.fromCharCode(...u.subarray(i, i + 0x8000));
  return btoa(bin);
};
export const unb64 = (s: string): Uint8Array => {
  if (typeof s !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4 !== 0) throw new Error('invalid base64');
  const bin = atob(s), out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};
const rand = (n: number) => globalThis.crypto.getRandomValues(new Uint8Array(n));
const bs = (u: Uint8Array) => u as unknown as BufferSource;

export interface KeyPairExport { publicKey: string; privateKeyJwk: JsonWebKey }

export async function generateIdentityKeyPair(): Promise<KeyPairExport> {
  const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey', 'deriveBits']);
  return {
    publicKey: b64(new Uint8Array(await subtle.exportKey('raw', kp.publicKey))),
    privateKeyJwk: await subtle.exportKey('jwk', kp.privateKey),
  };
}

/** Preferred for browsers: the private key is NON-extractable (cannot be read out via exportKey, even by page scripts)
 *  and can be persisted as a CryptoKey in IndexedDB. */
export async function generateDeviceKeyPair(): Promise<{ publicKey: string; privateKey: CryptoKey }> {
  const kp = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveKey', 'deriveBits']);
  return { publicKey: b64(new Uint8Array(await subtle.exportKey('raw', kp.publicKey))), privateKey: kp.privateKey };
}

/** Throws unless `raw` is a valid uncompressed P-256 point (65 bytes, 0x04 prefix, on the curve). */
export async function assertValidPublicKey(raw: string): Promise<void> {
  const u = unb64(raw);
  if (u.length !== 65 || u[0] !== 0x04) throw new Error('invalid public key');
  await importPub(raw); // WebCrypto rejects points not on the curve
}

export async function publicKeyFingerprint(raw: string): Promise<string> {
  return sha256Hex(unb64(raw));
}

const importPub = (raw: string) =>
  subtle.importKey('raw', bs(unb64(raw)), { name: 'ECDH', namedCurve: 'P-256' }, true, []);

async function wrapKeyFor(shared: CryptoKey, salt: Uint8Array, info: string) {
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: bs(salt), info: bs(enc.encode(info)) } as HkdfParams,
    shared, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function ecdhToHkdf(priv: CryptoKey, pub: CryptoKey) {
  const bits = await subtle.deriveBits({ name: 'ECDH', public: pub }, priv, 256);
  return subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey', 'deriveBits']);
}

export interface WrappedKey { ephemeralPublicKey: string; salt: string; iv: string; wrapped: string }

/** Wrap a raw FEK for one recipient. `context` (mediaId|recipientId) is bound as AAD. */
export async function wrapFek(fek: Uint8Array, recipientPublicKey: string, context: string): Promise<WrappedKey> {
  const eph = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey', 'deriveBits']);
  const base = await ecdhToHkdf(eph.privateKey, await importPub(recipientPublicKey));
  const salt = rand(32), iv = rand(12);
  const kek = await wrapKeyFor(base, salt, 'encryptus-fek-wrap-v1');
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv: bs(iv), additionalData: bs(enc.encode(context)) }, kek, bs(fek));
  return {
    ephemeralPublicKey: b64(new Uint8Array(await subtle.exportKey('raw', eph.publicKey))),
    salt: b64(salt), iv: b64(iv), wrapped: b64(new Uint8Array(ct)),
  };
}

export function assertWellFormedEnvelope(w: WrappedKey): void {
  const len = (v: unknown) => { try { return unb64(v as string).length; } catch { return -1; } };
  if (!w || len(w.ephemeralPublicKey) !== 65 || len(w.salt) !== 32 || len(w.iv) !== 12 || len(w.wrapped) !== 32 + TAG) {
    throw new Error('invalid envelope');
  }
}

export async function unwrapFek(w: WrappedKey, privateKey: JsonWebKey | CryptoKey, context: string): Promise<Uint8Array> {
  assertWellFormedEnvelope(w);
  const priv = 'type' in privateKey && (privateKey as CryptoKey).type === 'private'
    ? (privateKey as CryptoKey)
    : await subtle.importKey('jwk', privateKey as JsonWebKey, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveKey', 'deriveBits']);
  const base = await ecdhToHkdf(priv, await importPub(w.ephemeralPublicKey));
  const kek = await wrapKeyFor(base, unb64(w.salt), 'encryptus-fek-wrap-v1');
  const pt = await subtle.decrypt({ name: 'AES-GCM', iv: bs(unb64(w.iv)), additionalData: bs(enc.encode(context)) }, kek, bs(unb64(w.wrapped)));
  return new Uint8Array(pt);
}

export const generateFek = () => rand(32);

export const chunkIv = (base: Uint8Array, i: number) => {
  const iv = base.slice(); new DataView(iv.buffer).setUint32(8, i, false); return iv; // 8B random prefix + 4B counter
};
export const chunkAad = (mediaId: string, i: number, last: boolean) => enc.encode(`${mediaId}|${i}|${last ? 1 : 0}`);

/** Output: 8-byte nonce prefix || for each chunk: ciphertext+tag. Chunk index and final-flag are authenticated
 *  (prevents reordering, truncation and cross-file splicing). */
export async function encryptFile(data: Uint8Array, fek: Uint8Array, mediaId: string): Promise<Uint8Array> {
  const key = await subtle.importKey('raw', bs(fek), 'AES-GCM', false, ['encrypt']);
  const prefix = rand(8), base = new Uint8Array(12); base.set(prefix);
  const n = Math.max(1, Math.ceil(data.length / CHUNK_SIZE));
  if (n > MAX_CHUNKS) throw new Error('file too large');
  const parts: Uint8Array[] = [prefix];
  for (let i = 0; i < n; i++) {
    const c = data.subarray(i * CHUNK_SIZE, (i + 1) * CHUNK_SIZE);
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv: bs(chunkIv(base, i)), additionalData: bs(chunkAad(mediaId, i, i === n - 1)) }, key, bs(c));
    parts.push(new Uint8Array(ct));
  }
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0)); let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export async function decryptFile(blob: Uint8Array, fek: Uint8Array, mediaId: string): Promise<Uint8Array> {
  if (blob.length < 8 + TAG) throw new Error('ciphertext too short');
  const key = await subtle.importKey('raw', bs(fek), 'AES-GCM', false, ['decrypt']);
  const base = new Uint8Array(12); base.set(blob.subarray(0, 8));
  const body = blob.subarray(8), step = CHUNK_SIZE + TAG;
  const n = Math.max(1, Math.ceil(body.length / step)), out: Uint8Array[] = [];
  for (let i = 0; i < n; i++) {
    const c = body.subarray(i * step, (i + 1) * step);
    out.push(new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: bs(chunkIv(base, i)), additionalData: bs(chunkAad(mediaId, i, i === n - 1)) }, key, bs(c))));
  }
  const res = new Uint8Array(out.reduce((a, p) => a + p.length, 0)); let o = 0;
  for (const p of out) { res.set(p, o); o += p.length; }
  return res;
}

/** Secure-link support: FEK encrypted under a random 256-bit link secret that lives only in the URL #fragment
 *  (never sent to the server). Bearer capability: anyone holding the full link can decrypt. */
export const generateLinkSecret = () => rand(32);
export async function encryptFekWithSecret(fek: Uint8Array, secret: Uint8Array, mediaId: string): Promise<{ iv: string; wrapped: string }> {
  const key = await subtle.importKey('raw', bs(secret), 'AES-GCM', false, ['encrypt']);
  const iv = rand(12);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv: bs(iv), additionalData: bs(enc.encode(`encryptus-link-v1|${mediaId}`)) }, key, bs(fek));
  return { iv: b64(iv), wrapped: b64(new Uint8Array(ct)) };
}
export async function decryptFekWithSecret(e: { iv: string; wrapped: string }, secret: Uint8Array, mediaId: string): Promise<Uint8Array> {
  const key = await subtle.importKey('raw', bs(secret), 'AES-GCM', false, ['decrypt']);
  return new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: bs(unb64(e.iv)), additionalData: bs(enc.encode(`encryptus-link-v1|${mediaId}`)) }, key, bs(unb64(e.wrapped))));
}

// ════════════════════════════════════════════════════════════════════════════
// Identity bundle (ECDH key + SEPARATE ECDSA signing key), fingerprints, safety numbers
// ════════════════════════════════════════════════════════════════════════════
import { argon2id } from 'hash-wasm'

export const SIGNING_ALGORITHM = 'ECDSA-P256-SHA256'
/** v2 binds `partsRoot` (digest root over per-part SHA-256, see @encryptus/transfer). v1 (whole-file `ciphertextSha256`) still verifies for legacy media. */
export const MANIFEST_VERSION = 2
const utf8 = (s: string) => enc.encode(s)
const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0)); let o = 0
  for (const p of parts) { out.set(p, o); o += p.length }
  return out
}

/** Key separation: the key-agreement key (ECDH) is never used to sign, and the signing key (ECDSA) never to agree. */
export async function generateIdentityBundle() {
  const ecdh = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveKey', 'deriveBits'])
  const sign = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  return {
    ecdhPublicKey: b64(new Uint8Array(await subtle.exportKey('raw', ecdh.publicKey))),
    signingPublicKey: b64(new Uint8Array(await subtle.exportKey('raw', sign.publicKey))),
    // Extractable ONLY so the caller can create the encrypted backup; callers must re-import as non-extractable and drop these.
    ecdhPrivateKeyJwk: await subtle.exportKey('jwk', ecdh.privateKey),
    signingPrivateKeyJwk: await subtle.exportKey('jwk', sign.privateKey),
  }
}

export async function importPrivateKeysNonExtractable(ecdhJwk: JsonWebKey, signingJwk: JsonWebKey) {
  return {
    ecdh: await subtle.importKey('jwk', ecdhJwk, { name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveKey', 'deriveBits']),
    signing: await subtle.importKey('jwk', signingJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']),
  }
}

/** Fingerprint of the whole key bundle (format 2). With no signing key it is the legacy ECDH-only fingerprint (format 1). */
export async function bundleFingerprint(ecdhPublicKey: string, signingPublicKey?: string | null): Promise<string> {
  if (!signingPublicKey) return sha256Hex(unb64(ecdhPublicKey))
  return sha256Hex(concat(utf8('encryptus-key-bundle-v1'), new Uint8Array([0]), unb64(ecdhPublicKey), unb64(signingPublicKey)))
}

export interface PeerKeyRef { userId: string; fingerprint: string }

/** Symmetric 60-digit safety number for a pair of identities (12 groups of 5). Any key change changes the number. */
export async function safetyNumber(a: PeerKeyRef, b: PeerKeyRef): Promise<string> {
  const [x, y] = [a, b].sort((p, q) => (p.userId < q.userId ? -1 : p.userId > q.userId ? 1 : 0))
  const d = new Uint8Array(await subtle.digest('SHA-512', bs(utf8(`encryptus-safety-v1|${x.userId}|${x.fingerprint}|${y.userId}|${y.fingerprint}`))))
  const groups: string[] = []
  for (let i = 0; i < 12; i++) {
    let v = 0n
    for (let j = 0; j < 5; j++) v = (v << 8n) | BigInt(d[i * 5 + j])
    groups.push((v % 100000n).toString().padStart(5, '0'))
  }
  return groups.join(' ')
}

/** Text carried by the verification QR code; both parties derive the identical string, so a scan is an equality check. */
export async function verificationPayload(a: PeerKeyRef, b: PeerKeyRef): Promise<string> {
  const [x, y] = [a, b].sort((p, q) => (p.userId < q.userId ? -1 : 1))
  return `encryptus-verify:v1:${x.userId}:${x.fingerprint}:${y.userId}:${y.fingerprint}`
}

// ════════════════════════════════════════════════════════════════════════════
// Sender authentication: signed media manifest
// ════════════════════════════════════════════════════════════════════════════
export interface MediaManifest {
  mediaId: string; conversationId: string; senderId: string; senderKeyId: string
  /** v2 (current): digest root of the uploaded parts. */ partsRoot?: string
  /** v1 (legacy whole-buffer uploads only). Exactly one of partsRoot / ciphertextSha256 is set. */ ciphertextSha256?: string
  plaintextSize: number; filename: string; mimeType: string
  signedAt: string // ISO-8601, stored verbatim so it can be re-verified
  recipients: Array<{ userId: string; keyId: string }>
}

const FILENAME_SAFE = /[^\w.-]/g
/** Same rule the server enforces (it refuses names that are not already in this form). */
export const sanitizeFilename = (name: string) => (name.split(/[\\/]/).pop() || '').replace(FILENAME_SAFE, '_').slice(0, 255)

/** Deterministic byte string that is signed. Fixed field order; recipients sorted; values must not contain line breaks. */
export function canonicalManifest(m: MediaManifest): Uint8Array {
  const f = (k: string, v: string | number) => {
    const s = String(v)
    if (/[\r\n]/.test(s)) throw new Error('invalid manifest value')
    return `${k}=${s}`
  }
  const v2 = m.partsRoot !== undefined
  if (v2 === (m.ciphertextSha256 !== undefined)) throw new Error('manifest must carry exactly one of partsRoot / ciphertextSha256')
  const rec = [...m.recipients].map((r) => `${r.userId}:${r.keyId}`).sort().join(',')
  return utf8([
    `encryptus-media-manifest-v${v2 ? 2 : 1}`,
    f('mediaId', m.mediaId), f('conversationId', m.conversationId), f('senderId', m.senderId), f('senderKeyId', m.senderKeyId),
    v2 ? f('partsRoot', m.partsRoot!) : f('ciphertextSha256', m.ciphertextSha256!), f('plaintextSize', m.plaintextSize), f('filename', m.filename), f('mimeType', m.mimeType),
    f('signedAt', m.signedAt), f('recipients', rec),
  ].join('\n'))
}

export async function signManifest(m: MediaManifest, signingPrivateKey: CryptoKey): Promise<string> {
  return b64(new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signingPrivateKey, bs(canonicalManifest(m)))))
}

export async function verifyManifest(m: MediaManifest, signatureB64: string, signingPublicKey: string): Promise<boolean> {
  try {
    const sig = unb64(signatureB64)
    if (sig.length !== 64) return false
    await assertValidPublicKey(signingPublicKey)
    const key = await subtle.importKey('raw', bs(unb64(signingPublicKey)), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
    return await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, bs(sig), bs(canonicalManifest(m)))
  } catch { return false }
}

// ════════════════════════════════════════════════════════════════════════════
// Passphrase-encrypted private-key backup (Argon2id → AES-256-GCM)
// ════════════════════════════════════════════════════════════════════════════
export interface BackupRecord { keyId: string; ecdhJwk: JsonWebKey; signingJwk: JsonWebKey }
export interface KeyBackup {
  v: 1
  kdf: { name: 'argon2id'; m: number; t: number; p: number; salt: string }
  iv: string
  ct: string
}
export const BACKUP_KDF = { m: 65536, t: 3, p: 1 } as const // 64 MiB, 3 passes: ~0.2-0.6 s in browsers; see docs/KEY_MANAGEMENT.md
export const MIN_BACKUP_PASSPHRASE = 12
const KDF_LIMITS = { mMin: 19456, mMax: 262144, tMin: 2, tMax: 10, pMin: 1, pMax: 4 }

async function backupKey(passphrase: string, kdf: KeyBackup['kdf']) {
  const raw = await argon2id({ password: passphrase.normalize('NFKC'), salt: unb64(kdf.salt), parallelism: kdf.p, iterations: kdf.t, memorySize: kdf.m, hashLength: 32, outputType: 'binary' })
  return subtle.importKey('raw', bs(raw), 'AES-GCM', false, ['encrypt', 'decrypt'])
}
const backupAad = (userId: string, kdf: KeyBackup['kdf']) => utf8(`encryptus-backup-v1|${userId}|${kdf.name}|${kdf.m}|${kdf.t}|${kdf.p}|${kdf.salt}`)

export async function createBackup(records: BackupRecord[], passphrase: string, userId: string): Promise<KeyBackup> {
  if (typeof passphrase !== 'string' || passphrase.length < MIN_BACKUP_PASSPHRASE) throw new Error('passphrase too short')
  if (!records.length) throw new Error('nothing to back up')
  const kdf: KeyBackup['kdf'] = { name: 'argon2id', ...BACKUP_KDF, salt: b64(rand(16)) }
  const iv = rand(12)
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv: bs(iv), additionalData: bs(backupAad(userId, kdf)) }, await backupKey(passphrase, kdf), bs(utf8(JSON.stringify({ v: 1, records }))))
  return { v: 1, kdf, iv: b64(iv), ct: b64(new Uint8Array(ct)) }
}

export async function openBackup(b: KeyBackup, passphrase: string, userId: string): Promise<BackupRecord[]> {
  const k = b?.kdf
  if (!b || b.v !== 1 || !k || k.name !== 'argon2id' || !Number.isInteger(k.m) || !Number.isInteger(k.t) || !Number.isInteger(k.p)
    || k.m < KDF_LIMITS.mMin || k.m > KDF_LIMITS.mMax || k.t < KDF_LIMITS.tMin || k.t > KDF_LIMITS.tMax || k.p < KDF_LIMITS.pMin || k.p > KDF_LIMITS.pMax) {
    throw new Error('unsupported backup') // also bounds work a malicious server could force on the client
  }
  let pt: ArrayBuffer
  try {
    pt = await subtle.decrypt({ name: 'AES-GCM', iv: bs(unb64(b.iv)), additionalData: bs(backupAad(userId, k)) }, await backupKey(passphrase, k), bs(unb64(b.ct)))
  } catch { throw new Error('wrong passphrase or damaged backup') }
  const parsed = JSON.parse(new TextDecoder().decode(pt))
  if (parsed?.v !== 1 || !Array.isArray(parsed.records)) throw new Error('unsupported backup')
  return parsed.records as BackupRecord[]
}

// End-to-end encrypted text messages (docs/MESSAGING.md).
export * from './message'

// Bounded-memory streaming layer (same V1 wire format). See stream.ts and docs/STREAMING.md.
export * from './stream'

// Key-transparency primitives (Merkle log, signed tree heads). See docs/KEY_TRANSPARENCY.md.
export * from './transparency'

// Mandatory durable resume ledger.
export * from './resume'

// Durable IndexedDB ledger store (browser).
export * from './idb-ledger'
