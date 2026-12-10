/**
 * Trust-on-first-use pinning with explicit verification.
 * For every contact this device remembers WHICH key bundle it first saw and whether the user verified it out-of-band
 * (safety number / QR). A different key later is reported as KEY_CHANGED and blocks sending/viewing until the user
 * explicitly accepts it - this is what turns a silent server-side key substitution into a visible event.
 * Limits: the very first key seen for a contact is trusted unless the user verified it; there is no key-transparency log.
 */
export type TrustState = 'UNVERIFIED' | 'VERIFIED'

export interface PeerTrust {
  selfId: string
  peerId: string
  keyId: string
  fingerprint: string
  state: TrustState
  firstSeenAt: number
  verifiedAt?: number
  history: Array<{ keyId: string; fingerprint: string; seenAt: number }>
}

export interface TrustStore {
  get(selfId: string, peerId: string): Promise<PeerTrust | null>
  put(t: PeerTrust): Promise<void>
}

export type Observation =
  | { kind: 'NEW'; state: TrustState }
  | { kind: 'SAME'; state: TrustState }
  | { kind: 'PREVIOUS'; state: TrustState }   // an older key that was pinned before a (acknowledged) rotation
  | { kind: 'CHANGED'; previous: PeerTrust }

export async function observePeer(store: TrustStore, selfId: string, peerId: string, key: { id: string; fingerprint: string }): Promise<Observation> {
  const cur = await store.get(selfId, peerId)
  if (!cur) {
    await store.put({ selfId, peerId, keyId: key.id, fingerprint: key.fingerprint, state: 'UNVERIFIED', firstSeenAt: Date.now(), history: [] })
    return { kind: 'NEW', state: 'UNVERIFIED' }
  }
  if (cur.fingerprint === key.fingerprint) return { kind: 'SAME', state: cur.state }
  if (cur.history.some((h) => h.fingerprint === key.fingerprint)) return { kind: 'PREVIOUS', state: 'UNVERIFIED' }
  return { kind: 'CHANGED', previous: cur }
}

/** The user chose to trust the new key: pin it (UNVERIFIED until re-verified) and keep the old one in history. */
export async function acceptKeyChange(store: TrustStore, selfId: string, peerId: string, key: { id: string; fingerprint: string }) {
  const cur = await store.get(selfId, peerId)
  const history = cur ? [...cur.history, { keyId: cur.keyId, fingerprint: cur.fingerprint, seenAt: cur.firstSeenAt }] : []
  await store.put({ selfId, peerId, keyId: key.id, fingerprint: key.fingerprint, state: 'UNVERIFIED', firstSeenAt: Date.now(), history })
}

export async function markVerified(store: TrustStore, selfId: string, peerId: string) {
  const cur = await store.get(selfId, peerId)
  if (!cur) throw new Error('unknown contact')
  await store.put({ ...cur, state: 'VERIFIED', verifiedAt: Date.now() })
}

const DB = 'encryptus-trust'
function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1)
    req.onupgradeneeded = () => { req.result.createObjectStore('peers', { keyPath: 'pk' }) }
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error)
  })
}
export const indexedDbTrustStore: TrustStore = {
  async get(selfId, peerId) {
    const db = await open()
    return new Promise((resolve, reject) => {
      const r = db.transaction('peers').objectStore('peers').get(`${selfId}:${peerId}`)
      r.onsuccess = () => { const v = r.result; if (!v) return resolve(null); const { pk: _pk, ...rest } = v; resolve(rest as PeerTrust) }
      r.onerror = () => reject(r.error)
    })
  },
  async put(t) {
    const db = await open()
    return new Promise((resolve, reject) => {
      const tx = db.transaction('peers', 'readwrite')
      tx.objectStore('peers').put({ ...t, pk: `${t.selfId}:${t.peerId}` })
      tx.oncomplete = () => resolve()
      tx.onerror = () => reject(tx.error)
    })
  },
}
export function memoryTrustStore(): TrustStore {
  const m = new Map<string, PeerTrust>()
  return { async get(s, p) { return m.get(`${s}:${p}`) ?? null }, async put(t) { m.set(`${t.selfId}:${t.peerId}`, { ...t }) } }
}
