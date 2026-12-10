import EmbeddedPostgres from 'embedded-postgres'
import pg from 'pg'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'

let server: EmbeddedPostgres | undefined
export const MIGRATIONS_DIR = path.join(__dirname, '..', 'prisma', 'migrations')
export const migrationNames = () =>
  fs.readdirSync(MIGRATIONS_DIR).filter((d) => /^\d+_/.test(d)).sort((a, b) => parseInt(a) - parseInt(b))

export async function setup() {
  const port = 54000 + Math.floor(Math.random() * 900)
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'encryptus-pg-'))
  server = new EmbeddedPostgres({ databaseDir: path.join(dir, 'data'), user: 'postgres', password: 'pw', port, persistent: false, onLog: () => {}, onError: () => {} })
  await server.initialise()
  await server.start()
  process.env.PG_TEST_PORT = String(port)

  const admin = new pg.Client({ host: 'localhost', port, user: 'postgres', password: 'pw', database: 'postgres' })
  await admin.connect()
  await admin.query('CREATE DATABASE tpl')
  await admin.end()
  const tpl = new pg.Client({ host: 'localhost', port, user: 'postgres', password: 'pw', database: 'tpl' })
  await tpl.connect()
  for (const m of migrationNames()) await tpl.query(fs.readFileSync(path.join(MIGRATIONS_DIR, m, 'migration.sql'), 'utf8'))
  await tpl.end()
}

export async function teardown() {
  await server?.stop()
}
