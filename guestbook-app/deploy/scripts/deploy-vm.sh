#!/usr/bin/env bash
set -euo pipefail

# Lightweight VM deployment helper (can be invoked by Ansible, AWS SSM, or GCP OS Config).
# Usage: ./deploy/scripts/deploy-vm.sh <env>   (e.g. dev | staging | prod)

TARGET_ENV="${1:-dev}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ENV_DIR="${REPO_ROOT}/envs/${TARGET_ENV}"

if [[ ! -f "${ENV_DIR}/release.yaml" ]]; then
  echo "Error: ${ENV_DIR}/release.yaml not found" >&2
  exit 1
fi

VERSION="$(awk '/version:/ {print $2}' "${ENV_DIR}/release.yaml")"
COMMIT="$(awk '/commit:/ {print $2}' "${ENV_DIR}/release.yaml")"

echo "[deploy-vm] Deploying guestbook-app version=${VERSION} commit=${COMMIT} to env=${TARGET_ENV}"

if command -v ansible-playbook >/dev/null 2>&1; then
  BATCH_SIZE=1
  if [[ "${TARGET_ENV}" == "dev" ]]; then
    BATCH_SIZE=100%
  fi
  ansible-playbook \
    -i "${ENV_DIR}/inventory.ini" \
    "${REPO_ROOT}/deploy/ansible/deploy.yml" \
    -e "target_env=${TARGET_ENV}" \
    -e "deploy_batch_size=${BATCH_SIZE}"
else
  echo "[deploy-vm] ansible-playbook not installed; dry-run summary:"
  echo "  Inventory: ${ENV_DIR}/inventory.ini"
  echo "  Release:   ${ENV_DIR}/release.yaml (version=${VERSION}, commit=${COMMIT})"
  echo "  Config:    ${ENV_DIR}/config.yaml"
fi
