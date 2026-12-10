import type { PendingStore, PendingUpload } from './client'

/** IndexedDB persistence for interrupted uploads (own envelope + session id only; see PendingUpload). */
const DB = 'encryptus-pending-uploads'
const STORE = 'pending'
const open = () => new Promise<IDBDatabase>((resolve, reject) => {
  const req = indexedDB.open(DB, 1)
  req.onupgradeneeded = () => { req.result.createObjectStore(STORE, { keyPath: 'key' }) }
  req.onsuccess = () => resolve(req.result)
  req.onerror = () => reject(req.error)
})
const run = async <T,>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> => {
  const db = await open()
  return new Promise<T>((resolve, reject) => {
    const tx = db.transaction(STORE, mode); const r = fn(tx.objectStore(STORE))
    tx.oncomplete = () => { db.close(); resolve(r.result) }
    tx.onerror = () => { db.close(); reject(tx.error) }
  })
}
export const indexedDbPendingStore: PendingStore = {
  get: async (key) => ((await run('readonly', (s) => s.get(key))) as PendingUpload | undefined) ?? null,
  put: async (r) => { await run('readwrite', (s) => s.put(r)) },
  delete: async (key) => { await run('readwrite', (s) => s.delete(key)) },
}
