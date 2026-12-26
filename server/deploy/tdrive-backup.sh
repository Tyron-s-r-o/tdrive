#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Snapshot of the tdrive-server database: a consistent copy while the server runs, checked, packed,
# old ones deleted. Needs sqlite3 and gzip.
#
#   tdrive-backup.sh                        /var/lib/tdrive/tdrive.sqlite3 → /var/lib/tdrive/backups
#   TDRIVE_DB=… TDRIVE_BACKUP_DIR=… TDRIVE_BACKUP_DAYS=30 tdrive-backup.sh
#   tdrive-backup.sh <directory> [days]     <directory>/data/tdrive.sqlite3 → <directory>/backups
#
# It does not copy the secret files: keep those apart from the database, once and encrypted.
set -eu
if [ $# -gt 0 ]; then
    DB="$1/data/tdrive.sqlite3"
    OUT="$1/backups"
    KEEP="${2:-14}"
else
    DB="${TDRIVE_DB:-/var/lib/tdrive/tdrive.sqlite3}"
    OUT="${TDRIVE_BACKUP_DIR:-/var/lib/tdrive/backups}"
    KEEP="${TDRIVE_BACKUP_DAYS:-14}"
fi
[ -f "$DB" ] || { echo "no database at $DB" >&2; exit 1; }
umask 077
mkdir -p "$OUT"
STAMP="$(date +%Y%m%d-%H%M%S)"
TMP="$OUT/.tdrive-$STAMP.sqlite3"
trap 'rm -f "$TMP" "$TMP.gz"' EXIT
sqlite3 "$DB" "VACUUM INTO '$TMP'"
[ "$(sqlite3 "$TMP" 'PRAGMA integrity_check;')" = "ok" ] || { echo "backup failed integrity check" >&2; exit 1; }
gzip -9 "$TMP"
mv "$TMP.gz" "$OUT/tdrive-$STAMP.sqlite3.gz"
find "$OUT" -name 'tdrive-*.sqlite3.gz' -mtime +"$KEEP" -delete
echo "backup ok: $OUT/tdrive-$STAMP.sqlite3.gz"
