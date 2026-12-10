#!/usr/bin/env bash
# Encrypted, checksummed backup of the database (+ optional media volume). Media files are already client-side ciphertext,
# the database holds wrapped keys and encrypted key backups - but the whole bundle is encrypted again at rest.
# Required env: PGHOST PGUSER PGDATABASE (PGPASSWORD via ~/.pgpass or env) BACKUP_DIR BACKUP_PASSPHRASE_FILE
# Optional: PGPORT (5432) MEDIA_DIR TRANSFER_DIR RETENTION_DAYS (30). Run as a role allowed to read everything (NOT the app role).
set -euo pipefail
: "${PGHOST:?}" "${PGUSER:?}" "${PGDATABASE:?}" "${BACKUP_DIR:?}" "${BACKUP_PASSPHRASE_FILE:?}"
export PGPORT="${PGPORT:-5432}"
umask 077
ts="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$BACKUP_DIR"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

pg_dump --format=custom --no-owner --file="$tmp/db.dump"
if [ -n "${MEDIA_DIR:-}" ]; then tar -C "$MEDIA_DIR" -cf "$tmp/media.tar" .; fi
# Chunked-transfer object store (ALL uploaded files live here; partial uploads in tmp/ and parts/ are skipped). Back it up in the
# same run as the database: PostgreSQL rows (UploadSession/Media) and objects must come from the same point in time.
if [ -n "${TRANSFER_DIR:-}" ]; then tar -C "$TRANSFER_DIR" --exclude=./tmp --exclude=./parts -cf "$tmp/transfer.tar" .; fi
( cd "$tmp" && sha256sum ./* > SHA256SUMS )

out="$BACKUP_DIR/encryptus-$ts.tar.gpg"
tar -C "$tmp" -cf - . | gpg --batch --yes --pinentry-mode loopback --passphrase-file "$BACKUP_PASSPHRASE_FILE" \
  --symmetric --cipher-algo AES256 --s2k-mode 3 --s2k-count 65011712 --compress-algo none -o "$out"
find "$BACKUP_DIR" -name 'encryptus-*.tar.gpg' -mtime "+${RETENTION_DAYS:-30}" -delete
echo "$out"
