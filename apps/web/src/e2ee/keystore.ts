/**
 * TEMPORARY private-key persistence (see docs/KEY_MANAGEMENT.md).
 *
 * Private keys (ECDH + ECDSA signing) are stored as NON-EXTRACTABLE WebCrypto keys (CryptoKey objects) in IndexedDB.
 *  + Page scripts cannot read the key bytes; keys are never serialised, sent, or placed in localStorage.
 *  - Script running in this origin (e.g. via XSS) can still USE the keys while the browser profile is available.
 *  - Recovery is possible ONLY through the passphrase-encrypted backup created when the key was generated.
 */
export interface StoredKey {
  userId: string
  keyId: string
  publicKey: string
  signingPublicKey: string | null
  privateKey: CryptoKey            // ECDH (key agreement) - decrypts file-key envelopes
  signingKey: CryptoKey | null     // ECDSA (signatures) - null for pre-signing legacy keys
  createdAt: number
}

export interface KeyStore {
  list(userId: string): Promise<StoredKey[]>
  put(rec: StoredKey): Promise<void>
}

const DB = 'encryptus-keystore'
const STORE = 'keys'

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1)
    req.onupgradeneeded = () => {
      req.result.createObjectStore(STORE, { keyPath: 'pk' }).createIndex('userId', 'userId')
    }
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error)
  })
}

export const indexedDbKeyStore: KeyStore = {
  async list(userId) {
    const db = await open()
    return new Promise((resolve, reject) => {
      const req = db.transaction(STORE).objectStore(STORE).index('userId').getAll(userId)
      req.onsuccess = () =>
        resolve((req.result as Array<StoredKey & { pk: string }>).map(({ pk: _pk, ...rest }) => ({ ...rest, signingPublicKey: rest.signingPublicKey ?? null, signingKey: rest.signingKey ?? null })))
      req.onerror = () => reject(req.error)
    })
  },
  async put(rec) {
    const db = await open()
    return new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, 'readwrite')
      tx.objectStore(STORE).put({ ...rec, pk: `${rec.userId}:${rec.keyId}` })
      tx.oncomplete = () => resolve()
      tx.onerror = () => reject(tx.error)
    })
  },
}

export function memoryKeyStore(): KeyStore {
  const rows = new Map<string, StoredKey>()
  return {
    async list(userId) { return [...rows.values()].filter((r) => r.userId === userId) },
    async put(rec) { rows.set(`${rec.userId}:${rec.keyId}`, rec) },
  }
}
