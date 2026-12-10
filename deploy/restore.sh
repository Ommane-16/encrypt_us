#!/usr/bin/env bash
# Restore an encrypted backup into a NEW database and prove it is intact before anyone points the app at it.
# Usage: restore.sh <backup.tar.gpg>
# Required env: PGHOST PGUSER TARGET_DB BACKUP_PASSPHRASE_FILE   Optional: PGPORT RESTORE_MEDIA_DIR RESTORE_TRANSFER_DIR
# Exit codes: 0 restored AND audit chain verified; 3 checksum failure; 4 audit chain broken after restore.
set -euo pipefail
: "${PGHOST:?}" "${PGUSER:?}" "${TARGET_DB:?}" "${BACKUP_PASSPHRASE_FILE:?}"
export PGPORT="${PGPORT:-5432}"
umask 077
in="${1:?usage: restore.sh <backup.tar.gpg>}"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT

gpg --batch --pinentry-mode loopback --passphrase-file "$BACKUP_PASSPHRASE_FILE" --decrypt "$in" | tar -C "$tmp" -xf -
( cd "$tmp" && sha256sum --check --quiet SHA256SUMS ) || { echo "CHECKSUM FAILURE: backup is damaged or tampered" >&2; exit 3; }

createdb "$TARGET_DB"
pg_restore --no-owner --exit-on-error --dbname="$TARGET_DB" "$tmp/db.dump"
if [ -f "$tmp/transfer.tar" ] && [ -n "${RESTORE_TRANSFER_DIR:-}" ]; then mkdir -p "$RESTORE_TRANSFER_DIR" && tar -C "$RESTORE_TRANSFER_DIR" -xf "$tmp/transfer.tar"; fi
if [ -f "$tmp/media.tar" ] && [ -n "${RESTORE_MEDIA_DIR:-}" ]; then mkdir -p "$RESTORE_MEDIA_DIR" && tar -C "$RESTORE_MEDIA_DIR" -xf "$tmp/media.tar"; fi

bad="$(psql -X -At --dbname="$TARGET_DB" -c 'SELECT bad_seq || chr(58) || problem FROM audit_verify_chain()')"
if [ -n "$bad" ]; then echo "AUDIT CHAIN BROKEN AFTER RESTORE: $bad" >&2; exit 4; fi
echo "restored into $TARGET_DB; audit chain verified"
