-- Least-privilege roles. Run ONCE as a superuser after creating the database, then run migrations as the MIGRATOR role
-- (DATABASE_URL_MIGRATE) and the API as the APP role (DATABASE_URL). Replace the passwords (psql -v app_pw=... -v mig_pw=...).
--
-- Why: the application only needs DML. If the API process is compromised, the attacker must NOT be able to:
--   * alter/disable the audit-log triggers (needs table OWNERSHIP)        -> the app role owns nothing
--   * update/delete/truncate audit rows (blocked by trigger AND by grant) -> UPDATE/DELETE/TRUNCATE revoked on "AuditLog"
--   * change schema, create roles, or read other databases                -> NOSUPERUSER NOCREATEDB NOCREATEROLE
-- A PostgreSQL superuser or the table owner can still rewrite history: that is what external signed checkpoints are for.
CREATE ROLE encryptus_migrator LOGIN PASSWORD :'mig_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE;
CREATE ROLE encryptus_app      LOGIN PASSWORD :'app_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;

GRANT ALL ON SCHEMA public TO encryptus_migrator;
GRANT USAGE ON SCHEMA public TO encryptus_app;

-- Objects created later by the migrator automatically become usable by the app role:
ALTER DEFAULT PRIVILEGES FOR ROLE encryptus_migrator IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO encryptus_app;
ALTER DEFAULT PRIVILEGES FOR ROLE encryptus_migrator IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO encryptus_app;
ALTER DEFAULT PRIVILEGES FOR ROLE encryptus_migrator IN SCHEMA public GRANT EXECUTE ON FUNCTIONS TO encryptus_app;

-- Run this block AFTER the migrations have been applied (and after every migration that adds tables):
--   GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO encryptus_app;
--   GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO encryptus_app;
--   REVOKE UPDATE, DELETE, TRUNCATE ON "AuditLog" FROM encryptus_app;
--   REVOKE ALL ON "_prisma_migrations" FROM encryptus_app;
