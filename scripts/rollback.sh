#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.yml}"
TARGET_TAG="${TARGET_TAG:-rollback-prev}"
SAVE_CURRENT="false"
DRY_RUN="false"
SERVICES=("backend" "background-worker" "scheduler" "frontend")

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN="true"
      shift
      ;;
    --save-current)
      SAVE_CURRENT="true"
      shift
      ;;
    --tag)
      TARGET_TAG="$2"
      shift 2
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

if [[ "${DRY_RUN}" == "true" ]]; then
  if [[ "${SAVE_CURRENT}" == "true" ]]; then
    echo "[dry-run] Would snapshot current service images with tag :${TARGET_TAG}"
  else
    echo "[dry-run] Would roll back services (${SERVICES[*]}) to image tag :${TARGET_TAG}"
    echo "[dry-run] Would run docker compose -f ${COMPOSE_FILE} up -d --no-build ${SERVICES[*]}"
    echo "[dry-run] Would verify backend and frontend health endpoints"
  fi
  exit 0
fi

PROJECT_NAME="${COMPOSE_PROJECT_NAME:-$(basename "$(pwd)" | tr '[:upper:]' '[:lower:]' | tr -cd '[:alnum:]_-')}"

if [[ "${SAVE_CURRENT}" == "true" ]]; then
  for svc in "${SERVICES[@]}"; do
    img_id="$(docker compose -f "${COMPOSE_FILE}" images -q "${svc}" | head -n 1 || true)"
    if [[ -n "${img_id}" ]]; then
      docker tag "${img_id}" "${PROJECT_NAME}-${svc}:${TARGET_TAG}"
      echo "Tagged ${svc} (${img_id}) -> ${PROJECT_NAME}-${svc}:${TARGET_TAG}"
    fi
  done
  exit 0
fi

echo "Rolling back SentinelX AI services to tag :${TARGET_TAG}..."
for svc in "${SERVICES[@]}"; do
  rollback_img="${PROJECT_NAME}-${svc}:${TARGET_TAG}"
  if ! docker image inspect "${rollback_img}" >/dev/null 2>&1; then
    echo "ERROR: Rollback image ${rollback_img} not found." >&2
    exit 1
  fi
  docker tag "${rollback_img}" "${PROJECT_NAME}-${svc}:latest"
done

docker compose -f "${COMPOSE_FILE}" up -d --no-build "${SERVICES[@]}"

echo "Waiting for rolled-back services to report healthy..."
for svc in backend frontend; do
  for _ in $(seq 1 20); do
    status="$(docker compose -f "${COMPOSE_FILE}" ps --format json "${svc}" 2>/dev/null || true)"
    if echo "${status}" | grep -q '"Health":"healthy"'; then
      echo "${svc} is healthy after rollback."
      break
    fi
    sleep 3
  done
done

echo "Rollback to :${TARGET_TAG} completed."
