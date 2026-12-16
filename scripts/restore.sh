#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.yml}"
BACKUP_DIR=""
DRY_RUN="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN="true"
      shift
      ;;
    --input-dir)
      BACKUP_DIR="$2"
      shift 2
      ;;
    *)
      if [[ -z "${BACKUP_DIR}" ]]; then
        BACKUP_DIR="$1"
        shift
      else
        echo "Unknown option: $1" >&2
        exit 2
      fi
      ;;
  esac
done

if [[ -z "${BACKUP_DIR}" || ! -d "${BACKUP_DIR}" ]]; then
  echo "ERROR: Valid backup directory required (--input-dir <path>)." >&2
  exit 1
fi

if [[ ! -f "${BACKUP_DIR}/manifest.json" ]]; then
  echo "ERROR: Backup manifest not found in ${BACKUP_DIR}." >&2
  exit 1
fi

if [[ -f "${BACKUP_DIR}/SHA256SUMS" ]]; then
  (cd "${BACKUP_DIR}" && (sha256sum -c SHA256SUMS >/dev/null 2>&1 || shasum -a 256 -c SHA256SUMS >/dev/null 2>&1))
fi

POSTGRES_USER="${POSTGRES_USER:-sentinelx}"
POSTGRES_DB="${POSTGRES_DB:-sentinelx}"

if [[ "${DRY_RUN}" == "true" ]]; then
  echo "[dry-run] Verified manifest and checksums in ${BACKUP_DIR}"
  echo "[dry-run] Would restore PostgreSQL (${POSTGRES_DB}) from ${BACKUP_DIR}/postgres.sql"
  echo "[dry-run] Would restore evidence volume from ${BACKUP_DIR}/evidence_data.tar.gz"
  echo "[dry-run] Would restart backend, background-worker, and scheduler"
  exit 0
fi

echo "Restoring SentinelX AI from ${BACKUP_DIR}..."

if [[ -f "${BACKUP_DIR}/postgres.sql" ]]; then
  docker compose -f "${COMPOSE_FILE}" exec -T postgresql \
    psql -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" < "${BACKUP_DIR}/postgres.sql"
fi

if [[ -f "${BACKUP_DIR}/evidence_data.tar.gz" ]]; then
  docker compose -f "${COMPOSE_FILE}" exec -T backend \
    tar -xzf - -C /app/data/evidence < "${BACKUP_DIR}/evidence_data.tar.gz"
fi

docker compose -f "${COMPOSE_FILE}" restart backend background-worker scheduler
echo "Restore completed successfully from ${BACKUP_DIR}"
