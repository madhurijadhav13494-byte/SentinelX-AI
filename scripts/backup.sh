#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.yml}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_ROOT="${BACKUP_ROOT:-./backups}"
BACKUP_DIR="${BACKUP_DIR:-${BACKUP_ROOT}/${TIMESTAMP}}"
DRY_RUN="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN="true"
      shift
      ;;
    --output-dir)
      BACKUP_DIR="$2"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

POSTGRES_USER="${POSTGRES_USER:-sentinelx}"
POSTGRES_DB="${POSTGRES_DB:-sentinelx}"
REDIS_PASSWORD="${REDIS_PASSWORD:-changeme-redis-password}"

mkdir -p "${BACKUP_DIR}"

if [[ "${DRY_RUN}" == "true" ]]; then
  echo "[dry-run] Would back up PostgreSQL (${POSTGRES_DB}) via docker compose -f ${COMPOSE_FILE} exec -T postgresql pg_dump"
  echo "[dry-run] Would trigger Redis BGSAVE and copy /data/dump.rdb"
  echo "[dry-run] Would export OpenSearch cluster health/indices metadata"
  echo "[dry-run] Would archive /app/data/evidence from backend container"
  cat > "${BACKUP_DIR}/manifest.json" <<EOF
{
  "timestamp": "${TIMESTAMP}",
  "compose_file": "${COMPOSE_FILE}",
  "dry_run": true,
  "artifacts": ["postgres.sql", "redis.rdb", "opensearch_indices.json", "evidence_data.tar.gz"]
}
EOF
  (cd "${BACKUP_DIR}" && sha256sum manifest.json > SHA256SUMS 2>/dev/null || shasum -a 256 manifest.json > SHA256SUMS)
  echo "Backup dry-run completed at ${BACKUP_DIR}"
  exit 0
fi

echo "Starting SentinelX AI Docker backup into ${BACKUP_DIR}..."

docker compose -f "${COMPOSE_FILE}" exec -T postgresql \
  pg_dump -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" --clean --if-exists \
  > "${BACKUP_DIR}/postgres.sql"

docker compose -f "${COMPOSE_FILE}" exec -T redis \
  redis-cli -a "${REDIS_PASSWORD}" BGSAVE >/dev/null
docker compose -f "${COMPOSE_FILE}" cp redis:/data/dump.rdb "${BACKUP_DIR}/redis.rdb" || true

docker compose -f "${COMPOSE_FILE}" exec -T opensearch \
  curl -fsS "http://127.0.0.1:9200/_cat/indices?format=json" \
  > "${BACKUP_DIR}/opensearch_indices.json" || echo "[]" > "${BACKUP_DIR}/opensearch_indices.json"

docker compose -f "${COMPOSE_FILE}" exec -T backend \
  tar -czf - -C /app/data/evidence . \
  > "${BACKUP_DIR}/evidence_data.tar.gz"

cat > "${BACKUP_DIR}/manifest.json" <<EOF
{
  "timestamp": "${TIMESTAMP}",
  "compose_file": "${COMPOSE_FILE}",
  "dry_run": false,
  "artifacts": ["postgres.sql", "redis.rdb", "opensearch_indices.json", "evidence_data.tar.gz"]
}
EOF

(cd "${BACKUP_DIR}" && (sha256sum * > SHA256SUMS 2>/dev/null || shasum -a 256 * > SHA256SUMS))
echo "Backup completed successfully: ${BACKUP_DIR}"
