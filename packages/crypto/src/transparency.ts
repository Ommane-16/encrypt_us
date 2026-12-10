/**
 * Key-transparency primitives: an append-only Merkle log (RFC 9162 §2.1 / RFC 6962 hashing) of key bindings, signed tree
 * heads, and CLIENT-SIDE verification of inclusion and consistency.
 *
 * What this gives (when integrated, see docs/KEY_TRANSPARENCY.md):
 *  - A client that fetches Alice's key can demand an inclusion proof against a signed tree head, and can later prove the log
 *    only ever grew (consistency), so a server cannot show different key histories to different clients WITHOUT that being
 *    detectable by anyone who compares tree heads (split-view detection needs head gossip/witnessing: NOT built).
 *  - It does NOT by itself stop a malicious server from serving modified JavaScript (the verifier would be replaced too).
 *
 * Only SHA-256 and ECDSA P-256 via Web Crypto are used. The tree hashing is the standard RFC 6962 construction
 * (0x00 leaf prefix, 0x01 node prefix) so that interoperable tooling and test vectors apply.
 * NOTE: no top-level use of ./index bindings (index re-exports this module).
 */
import { b64, unb64 } from './index'

const subtle = globalThis.crypto.subtle
const bs = (u: Uint8Array) => u as unknown as BufferSource
const te = new TextEncoder()

export type Hash = Uint8Array // 32 bytes
export const toHex = (u: Uint8Array) => Array.from(u, (x) => x.toString(16).padStart(2, '0')).join('')
export const fromHex = (h: string): Uint8Array => {
  if (!/^([0-9a-f]{2})*$/.test(h)) throw new Error('invalid hex')
  return Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16))
}
const sha = async (...parts: Uint8Array[]): Promise<Hash> => {
  const all = new Uint8Array(parts.reduce((a, p) => a + p.length, 0)); let o = 0
  for (const p of parts) { all.set(p, o); o += p.length }
  return new Uint8Array(await subtle.digest('SHA-256', bs(all)))
}
const eq = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i])
const ZERO = new Uint8Array([0]), ONE = new Uint8Array([1])

export const leafHash = (data: Uint8Array) => sha(ZERO, data)
export const nodeHash = (l: Hash, r: Hash) => sha(ONE, l, r)
export const emptyRoot = () => sha()

const largestPow2Below = (n: number) => { let k = 1; while (k * 2 < n) k *= 2; return k } // n >= 2

/** Merkle Tree Hash over already-hashed leaves (RFC 9162 §2.1.1). */
export async function merkleRoot(leaves: Hash[]): Promise<Hash> {
  if (leaves.length === 0) return emptyRoot()
  if (leaves.length === 1) return leaves[0]
  const k = largestPow2Below(leaves.length)
  return nodeHash(await merkleRoot(leaves.slice(0, k)), await merkleRoot(leaves.slice(k)))
}

// ── Proof generation (reference implementation for the log operator and for tests) ─────────────────────────────────
export async function inclusionProof(leaves: Hash[], index: number): Promise<Hash[]> {
  if (!Number.isInteger(index) || index < 0 || index >= leaves.length) throw new Error('index out of range')
  if (leaves.length === 1) return []
  const k = largestPow2Below(leaves.length)
  return index < k
    ? [...(await inclusionProof(leaves.slice(0, k), index)), await merkleRoot(leaves.slice(k))]
    : [...(await inclusionProof(leaves.slice(k), index - k)), await merkleRoot(leaves.slice(0, k))]
}

export async function consistencyProof(leaves: Hash[], oldSize: number): Promise<Hash[]> {
  const n = leaves.length
  if (!Number.isInteger(oldSize) || oldSize < 0 || oldSize > n) throw new Error('invalid sizes')
  if (oldSize === 0 || oldSize === n) return []
  const sub = async (m: number, d: Hash[], complete: boolean): Promise<Hash[]> => {
    if (m === d.length) return complete ? [] : [await merkleRoot(d)]
    const k = largestPow2Below(d.length)
    return m <= k
      ? [...(await sub(m, d.slice(0, k), complete)), await merkleRoot(d.slice(k))]
      : [...(await sub(m - k, d.slice(k), false)), await merkleRoot(d.slice(0, k))]
  }
  return sub(oldSize, leaves, true)
}

// ── Verification (RFC 9162 §2.1.3.2 and §2.1.4.2) ─────────────────────────────────────────────────────────────────
export async function verifyInclusion(leaf: Hash, index: number, treeSize: number, proof: Hash[], root: Hash): Promise<boolean> {
  try {
    if (!Number.isInteger(index) || !Number.isInteger(treeSize) || index < 0 || index >= treeSize) return false
    let fn = index, sn = treeSize - 1, r = leaf
    for (const p of proof) {
      if (p.length !== 32 || sn === 0) return false
      if (fn % 2 === 1 || fn === sn) {
        r = await nodeHash(p, r)
        if (fn % 2 === 0) while (fn % 2 === 0 && fn !== 0) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2) }
      } else {
        r = await nodeHash(r, p)
      }
      fn = Math.floor(fn / 2); sn = Math.floor(sn / 2)
    }
    return sn === 0 && eq(r, root)
  } catch { return false }
}

export async function verifyConsistency(oldSize: number, newSize: number, oldRoot: Hash, newRoot: Hash, proof: Hash[]): Promise<boolean> {
  try {
    if (!Number.isInteger(oldSize) || !Number.isInteger(newSize) || oldSize < 0 || oldSize > newSize) return false
    if (proof.some((p) => p.length !== 32)) return false
    if (oldSize === newSize) return proof.length === 0 && eq(oldRoot, newRoot)
    if (oldSize === 0) return proof.length === 0 // an empty tree is a prefix of every tree
    const path = (oldSize & (oldSize - 1)) === 0 ? [oldRoot, ...proof] : [...proof]
    if (path.length === 0) return false
    let fn = oldSize - 1, sn = newSize - 1
    while (fn % 2 === 1) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2) }
    let fr = path[0], sr = path[0]
    for (const c of path.slice(1)) {
      if (sn === 0) return false
      if (fn % 2 === 1 || fn === sn) {
        fr = await nodeHash(c, fr); sr = await nodeHash(c, sr)
        if (fn % 2 === 0) while (fn % 2 === 0 && fn !== 0) { fn = Math.floor(fn / 2); sn = Math.floor(sn / 2) }
      } else {
        sr = await nodeHash(sr, c)
      }
      fn = Math.floor(fn / 2); sn = Math.floor(sn / 2)
    }
    return sn === 0 && eq(fr, oldRoot) && eq(sr, newRoot)
  } catch { return false }
}

// ── Key-binding leaf ───────────────────────────────────────────────────────────────────────────────────────────────
export interface KeyBinding {
  userId: string; keyId: string; version: number; ecdhPublicKey: string; signingPublicKey: string; fingerprint: string
  status: 'ACTIVE' | 'REVOKED'; recordedAt: string
}
/** Deterministic encoding of what the log commits to. Revocation is a NEW entry (the log is append-only). */
export function keyBindingBytes(k: KeyBinding): Uint8Array {
  const f = (name: string, v: string | number) => {
    const s = String(v)
    if (/[\r\n]/.test(s)) throw new Error('invalid key binding value')
    return `${name}=${s}`
  }
  if (k.status !== 'ACTIVE' && k.status !== 'REVOKED') throw new Error('invalid key binding status')
  return te.encode(['encryptus-keybinding-v1', f('userId', k.userId), f('keyId', k.keyId), f('version', k.version), f('ecdh', k.ecdhPublicKey),
    f('signing', k.signingPublicKey), f('fingerprint', k.fingerprint), f('status', k.status), f('recordedAt', k.recordedAt)].join('\n'))
}

// ── Signed tree head ───────────────────────────────────────────────────────────────────────────────────────────────
export interface TreeHead { logId: string; size: number; rootHash: string /* hex */; timestamp: string }
export interface SignedTreeHead extends TreeHead { signature: string /* base64 P1363 */ }
const sthBytes = (h: TreeHead) => {
  if (/[\r\n]/.test(h.logId + h.timestamp)) throw new Error('invalid tree head')
  return te.encode(`encryptus-sth-v1\nlogId=${h.logId}\nsize=${h.size}\nroot=${h.rootHash}\ntimestamp=${h.timestamp}`)
}
export async function signTreeHead(h: TreeHead, logPrivateKey: CryptoKey): Promise<SignedTreeHead> {
  return { ...h, signature: b64(new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, logPrivateKey, bs(sthBytes(h))))) }
}
export async function verifyTreeHeadSignature(sth: SignedTreeHead, logPublicKeyRaw: string): Promise<boolean> {
  try {
    const sig = unb64(sth.signature)
    if (sig.length !== 64 || !/^[0-9a-f]{64}$/.test(sth.rootHash) || !Number.isInteger(sth.size) || sth.size < 0) return false
    const key = await subtle.importKey('raw', bs(unb64(logPublicKeyRaw)), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
    const { signature: _s, ...head } = sth
    return await subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, bs(sig), bs(sthBytes(head)))
  } catch { return false }
}
export async function generateLogSigningKey() {
  const kp = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])
  return { privateKey: kp.privateKey, publicKey: b64(new Uint8Array(await subtle.exportKey('raw', kp.publicKey))) }
}

// ── Client-side policy ─────────────────────────────────────────────────────────────────────────────────────────────
export type TransparencyFailure = 'BAD_SIGNATURE' | 'WRONG_LOG' | 'ROLLBACK' | 'INCONSISTENT' | 'SAME_SIZE_DIFFERENT_ROOT' | 'NOT_INCLUDED'
export type TransparencyResult = { ok: true } | { ok: false; reason: TransparencyFailure }

/** Verifies a new head against the head this device already trusts (persist `trusted` per device; NEVER silently reset it). */
export async function verifyHeadUpdate(
  trusted: TreeHead | null, next: SignedTreeHead, logPublicKeyRaw: string, expectedLogId: string, consistency: Hash[],
): Promise<TransparencyResult> {
  if (next.logId !== expectedLogId) return { ok: false, reason: 'WRONG_LOG' }
  if (!(await verifyTreeHeadSignature(next, logPublicKeyRaw))) return { ok: false, reason: 'BAD_SIGNATURE' }
  if (!trusted) return { ok: true } // first use: trust-on-first-use of the log head (document this limitation)
  if (next.size < trusted.size) return { ok: false, reason: 'ROLLBACK' }
  if (next.size === trusted.size && next.rootHash !== trusted.rootHash) return { ok: false, reason: 'SAME_SIZE_DIFFERENT_ROOT' }
  const okC = await verifyConsistency(trusted.size, next.size, fromHex(trusted.rootHash), fromHex(next.rootHash), consistency)
  return okC ? { ok: true } : { ok: false, reason: 'INCONSISTENT' }
}

/** A key binding is acceptable only if it is proven to be in the (already verified) head. */
export async function verifyKeyBindingIncluded(binding: KeyBinding, index: number, head: TreeHead, proof: Hash[]): Promise<TransparencyResult> {
  const ok = await verifyInclusion(await leafHash(keyBindingBytes(binding)), index, head.size, proof, fromHex(head.rootHash))
  return ok ? { ok: true } : { ok: false, reason: 'NOT_INCLUDED' }
}
