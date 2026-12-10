/** The least-privilege role setup in deploy/postgres/roles.sql, exercised on real PostgreSQL. */
import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import pg from 'pg'
import * as fs from 'fs'
import * as path from 'path'
import { newDb, adminQuery } from '../../test/pg-harness'
import { migrationNames, MIGRATIONS_DIR } from '../../test/pg-global-setup'

describe('least-privilege database roles', () => {
  let admin: any, app: pg.Pool, mig: pg.Pool
  const cfg = (db: string, user: string, password: string) => ({ host: 'localhost', port: Number(process.env.PG_TEST_PORT), user, password, database: db })
  beforeAll(async () => {
    const created = await newDb(true); admin = created.pool
    const dbName = (await admin.query('SELECT current_database() d')).rows[0].d
    const roles = fs.readFileSync(path.join(__dirname, '..', '..', '..', '..', 'deploy', 'postgres', 'roles.sql'), 'utf8')
    await adminQuery(`DROP ROLE IF EXISTS encryptus_app; DROP ROLE IF EXISTS encryptus_migrator;`).catch(() => {})
    // psql-style variables are not available through node-pg: substitute them.
    await admin.query(roles.replace(/:'mig_pw'/g, "'mig-pw'").replace(/:'app_pw'/g, "'app-pw'").replace(/--[^\n]*\n/g, '\n'))
    mig = new pg.Pool(cfg(dbName, 'encryptus_migrator', 'mig-pw'))
    for (const m of migrationNames()) await mig.query(fs.readFileSync(path.join(MIGRATIONS_DIR, m, 'migration.sql'), 'utf8'))
    await admin.query(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO encryptus_app; GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO encryptus_app; REVOKE UPDATE, DELETE, TRUNCATE ON "AuditLog" FROM encryptus_app`)
    app = new pg.Pool(cfg(dbName, 'encryptus_app', 'app-pw'))
  })
  afterAll(async () => { await app?.end(); await mig?.end() })

  it('the app role can do normal work, including writing chained audit events', async () => {
    await app.query(`INSERT INTO "User"(id,email,username,"passwordHash",name,"updatedAt") VALUES ('u','u@t','u','h','U',now())`)
    await app.query(`INSERT INTO "AuditLog"(id,"eventType","userId") VALUES ('a1','LOGIN','u')`)
    await app.query(`INSERT INTO "AuditLog"(id,"eventType") VALUES ('a2','LOGIN')`)
    expect((await app.query(`SELECT count(*)::int n FROM audit_verify_chain()`)).rows[0].n).toBe(0)
    expect((await app.query(`SELECT count(*)::int n FROM "AuditLog"`)).rows[0].n).toBe(2)
  })
  it('the app role cannot rewrite or delete audit history (privilege AND trigger)', async () => {
    await expect(app.query(`UPDATE "AuditLog" SET reason = 'x'`)).rejects.toThrow(/permission denied/)
    await expect(app.query(`DELETE FROM "AuditLog"`)).rejects.toThrow(/permission denied/)
    await expect(app.query(`TRUNCATE "AuditLog"`)).rejects.toThrow(/permission denied/)
  })
  it('the app role cannot disable the audit triggers, change schema, replace functions, or bypass triggers via replication role', async () => {
    await expect(app.query(`ALTER TABLE "AuditLog" DISABLE TRIGGER audit_chain_insert`)).rejects.toThrow(/must be owner/)
    await expect(app.query(`DROP TRIGGER audit_no_update ON "AuditLog"`)).rejects.toThrow(/must be owner/)
    await expect(app.query(`CREATE TABLE evil(x int)`)).rejects.toThrow(/permission denied/)
    await expect(app.query(`CREATE OR REPLACE FUNCTION audit_event_hash(bigint,text,text,text,text,text,text,text,text,timestamp,text) RETURNS text LANGUAGE sql AS $$ SELECT 'x' $$`)).rejects.toThrow(/permission denied|must be owner/)
    await expect(app.query(`SET session_replication_role = replica`)).rejects.toThrow(/permission denied/)
    await expect(app.query(`CREATE ROLE x`)).rejects.toThrow(/permission denied/)
  })
  it('the migrator (table owner) is the only non-superuser able to change structure', async () => {
    await expect(mig.query(`CREATE TABLE ok_for_migrations(x int)`)).resolves.toBeTruthy()
  })
})
