/**
 * Durable IndexedDB LedgerStore for resumable uploads (browser only).
 *
 * Durability: every append is its own `readwrite` transaction created with `durability: 'strict'` and `append()` resolves only on
 * `transaction.oncomplete` (i.e. after commit), so a record that `beginResumableEncryption` has been told is stored survives a
 * reload/crash. Ordering/concurrency: the sequence position is computed INSIDE the transaction and must match the record
 * (header at 0, chunk i at i+1); a second tab or a retry racing the first gets `LEDGER_STORE_FAILED` instead of interleaving.
 * Records contain digests and MACs only: no plaintext and no key material. Call `clear()` after completion or cancellation.
 * NOTE: no top-level use of ./index bindings (cycle).
 */
import type { LedgerRecord, LedgerStore } from './resume'
import { StreamCryptoError } from './stream'

const STORE = 'records'
const DB_NAME = 'encryptus-resume-ledger'

const reqP = <T>(r: IDBRequest<T>) => new Promise<T>((res, rej) => { r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error) })

export class IndexedDbLedgerStore implements LedgerStore {
  private readonly mediaId: string
  private readonly idb: IDBFactory
  private dbp?: Promise<IDBDatabase>

  constructor(mediaId: string, idb: IDBFactory = globalThis.indexedDB) {
    if (!mediaId) throw new StreamCryptoError('INVALID_OPTIONS', 'mediaId required')
    if (!idb) throw new StreamCryptoError('LEDGER_STORE_FAILED', 'IndexedDB is unavailable')
    this.mediaId = mediaId; this.idb = idb
  }

  private db(): Promise<IDBDatabase> {
    this.dbp ??= new Promise((res, rej) => {
      const open = this.idb.open(DB_NAME, 1)
      open.onupgradeneeded = () => { open.result.createObjectStore(STORE, { keyPath: ['mediaId', 'seq'] }) }
      open.onsuccess = () => res(open.result)
      open.onerror = () => rej(open.error)
    })
    return this.dbp
  }

  private range() { return IDBKeyRange.bound([this.mediaId, 0], [this.mediaId, Number.MAX_SAFE_INTEGER]) }

  async readAll(): Promise<LedgerRecord[]> {
    const db = await this.db()
    const rows: { seq: number; record: LedgerRecord }[] = await reqP(db.transaction(STORE, 'readonly').objectStore(STORE).getAll(this.range()))
    rows.sort((a, b) => a.seq - b.seq)
    return rows.map((r) => r.record)
  }

  async append(record: LedgerRecord): Promise<void> {
    const db = await this.db()
    await new Promise<void>((res, rej) => {
      const tx = db.transaction(STORE, 'readwrite', { durability: 'strict' })
      const os = tx.objectStore(STORE)
      tx.oncomplete = () => res()
      tx.onerror = () => rej(tx.error)
      tx.onabort = () => rej(tx.error ?? new Error('ledger transaction aborted'))
      const cnt = os.count(this.range())
      cnt.onsuccess = () => {
        const seq = cnt.result
        const ok = record.kind === 'header' ? seq === 0 : seq === record.index + 1
        if (!ok) { tx.abort(); return rej(new StreamCryptoError('LEDGER_STORE_FAILED', 'ledger position conflict (concurrent writer or replay)')) }
        os.add({ mediaId: this.mediaId, seq, record }) // add (not put): never overwrites an existing record
      }
    })
  }

  /** Remove this upload's ledger (after successful completion or cancellation). */
  async clear(): Promise<void> {
    const db = await this.db()
    await new Promise<void>((res, rej) => {
      const tx = db.transaction(STORE, 'readwrite', { durability: 'strict' })
      tx.objectStore(STORE).delete(this.range())
      tx.oncomplete = () => res(); tx.onerror = () => rej(tx.error)
    })
  }

  close() { void this.dbp?.then((d) => d.close()) }
}
