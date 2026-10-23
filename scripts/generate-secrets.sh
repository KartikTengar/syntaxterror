#!/usr/bin/env bash
#
# DroidTrace — local secret generation.
#
# Generates the Docker secrets used by infra/docker-compose.yml. Idempotent: existing
# secret files are preserved unless --force is passed, so restarting the stack never
# invalidates data already stored in Postgres/Redis/MinIO.
#
# Usage:
#   scripts/generate-secrets.sh            # create only missing secrets
#   scripts/generate-secrets.sh --force    # regenerate all secrets (DESTROYS data)
#
# Notes:
#   - On filesystems without POSIX permission support (exFAT, some FUSE mounts) files
#     stay world-writable. RustFS refuses world-writable *_FILE secrets, so a
#     rustfs.env companion file is also written for the S3 fallback override.
#     See infra/docker-compose.s3-fallback.yml and docs/DEVELOPMENT.md.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SECRET_DIR="${REPO_ROOT}/infra/secrets"

FORCE=0
if [[ "${1:-}" == "--force" ]]; then
  FORCE=1
  echo "WARNING: --force regenerates all secrets. Existing database/object data will be unreadable."
fi

mkdir -p "${SECRET_DIR}"

gen() {
  local name="$1" length="$2"
  local path="${SECRET_DIR}/${name}.txt"

  if [[ -f "${path}" && ${FORCE} -eq 0 ]]; then
    echo "  keep    ${name}.txt (exists)"
    return
  fi

  openssl rand -hex "${length}" > "${path}"
  chmod 0600 "${path}" 2>/dev/null || true
  echo "  create  ${name}.txt"
}

echo "Generating DroidTrace secrets in ${SECRET_DIR}"

# MinIO/RustFS access key must match the image's naming rules (>= 3 chars, printable).
if [[ -f "${SECRET_DIR}/minio_access_key.txt" && ${FORCE} -eq 0 ]]; then
  echo "  keep    minio_access_key.txt (exists)"
else
  printf 'droidtraceadmin' > "${SECRET_DIR}/minio_access_key.txt"
  chmod 0600 "${SECRET_DIR}/minio_access_key.txt" 2>/dev/null || true
  echo "  create  minio_access_key.txt"
fi

gen postgres_password 32
gen redis_password 32
gen minio_secret_key 32
gen secret_key 32
# Shared secret for the API's internal worker interface (Phase 03). The
# interface is closed when it is not set, so the worker cannot claim work.
gen worker_api_token 32
# Token for the authenticated /internal/metrics surface (Phase 16). The
# optional monitoring profile reads the same file, so a scrape is authorized
# without the value appearing in compose YAML, dashboards or command lines.
gen metrics_token 32

# Companion env file for the RustFS S3 fallback (see override header for rationale).
ACCESS_KEY="$(cat "${SECRET_DIR}/minio_access_key.txt")"
SECRET_KEY="$(cat "${SECRET_DIR}/minio_secret_key.txt")"
if [[ -f "${SECRET_DIR}/rustfs.env" && ${FORCE} -eq 0 ]]; then
  echo "  keep    rustfs.env (exists)"
else
  printf 'RUSTFS_ACCESS_KEY=%s\nRUSTFS_SECRET_KEY=%s\n' "${ACCESS_KEY}" "${SECRET_KEY}" \
    > "${SECRET_DIR}/rustfs.env"
  chmod 0600 "${SECRET_DIR}/rustfs.env" 2>/dev/null || true
  echo "  create  rustfs.env"
fi

echo
echo "Secrets ready. Both files below are gitignored and must never be committed:"
echo "  ${SECRET_DIR}"