import pg from 'pg'
import { randomUUID } from 'crypto'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { LocalBlobStore } from '../src/transfer/blob-store'
import type { TransferService } from '../src/transfer/transfer.service'
import { MediaService } from '../src/media/media.service'

const cfg = (database: string) => ({ host: 'localhost', port: Number(process.env.PG_TEST_PORT), user: 'postgres', password: 'pw', database })

export async function adminQuery(sql: string) {
  const c = new pg.Client(cfg('postgres')); await c.connect(); try { await c.query(sql) } finally { await c.end() }
}

/** Fresh database cloned from the migrated template (blank = true: empty DB, no migrations applied). */
export async function newDb(blank = false) {
  const name = `t_${randomUUID().replace(/-/g, '').slice(0, 16)}`
  await adminQuery(`CREATE DATABASE ${name} ${blank ? '' : 'TEMPLATE tpl'}`)
  const pool = new pg.Pool({ ...cfg(name), max: 40 })
  return { name, pool }
}

export async function makePgWorld() {
  const { pool } = await newDb()
  process.env.MEDIA_STORAGE_PATH = fs.mkdtempSync(path.join(os.tmpdir(), 'encryptus-pgmedia-'))
  const q = (sql: string, ...p: any[]) => pool.query(sql, p).then((r) => r.rows)

  // Prisma stand-in for the few model reads the link code does; link state itself goes through raw SQL on the REAL database.
  const prisma: any = {
    $queryRawUnsafe: (sql: string, ...p: any[]) => q(sql, ...p),
    media: {
      findUnique: async ({ where: { id } }: any) => {
        const [m] = await q('SELECT * FROM "Media" WHERE id = $1', id)
        if (!m) return null
        return { ...m, policies: await q('SELECT * FROM "AccessPolicy" WHERE "mediaId" = $1', id), mediaKeys: await q('SELECT * FROM "MediaKey" WHERE "mediaId" = $1', id) }
      },
    },
  }
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'encryptus-pgxfer-'))
  const blobs = new LocalBlobStore(root); await blobs.init()
  const media = new MediaService(prisma, { blobs } as unknown as TransferService, { contextForMedia: async () => null } as any)
  const pathOf = (key: string) => path.join(root, key)

  const user = async (name: string) => {
    const id = randomUUID()
    await q('INSERT INTO "User"(id,email,username,"passwordHash",name,"updatedAt") VALUES ($1,$2,$3,$4,$5,now())', id, `${name}@t.test`, name, 'x', name)
    return id
  }
  /** E2EE-shaped media row whose ciphertext object sits in the (test) blob store; only E2EE media can be link-shared. */
  const seedMedia = async (ownerId: string, opts: { ciphertext?: Buffer } = {}) => {
    const id = randomUUID(); const key = `objects/${id}.bin`
    const ct = opts.ciphertext ?? Buffer.from('ciphertext-bytes')
    fs.writeFileSync(pathOf(key), ct)
    await q(`INSERT INTO "Media"(id,"ownerId",filename,"mimeType","fileSize","ciphertextHash","encryptionAlgorithm","storagePath","encryptionVersion","ciphertextSize","updatedAt")
             VALUES ($1,$2,'f.bin','application/octet-stream',$3,$4,'AES-256-GCM',$5,1,$6,now())`, id, ownerId, ct.length, 'a'.repeat(64), key, ct.length)
    return id
  }
  const link = (id: string) => q('SELECT * FROM "Invitation" WHERE token = $1', id).then((r) => r[0])
  /** Test-only reset. Needs superuser (session_replication_role) because the audit log is append-only by trigger. */
  const reset = async () => {
    const c = await pool.connect()
    try {
      await c.query('SET session_replication_role = replica')
      await c.query('TRUNCATE "Invitation","AuditLog","MediaKey","AccessPolicy","Media","User" CASCADE')
      await c.query('SET session_replication_role = DEFAULT')
    } finally { c.release() }
  }
  const audit = (type: string) => q('SELECT * FROM "AuditLog" WHERE "eventType" = $1', type)
  return { pool, q, prisma, media, user, seedMedia, link, audit, reset, pathOf }
}
export type PgWorld = Awaited<ReturnType<typeof makePgWorld>>
