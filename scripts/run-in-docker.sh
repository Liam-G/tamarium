#!/usr/bin/env bash
set -euo pipefail

# Run Tamarium inside the reproducible Linux x86_64 container with pinned
# Tamarin 1.12.0 and Maude 3.5.1 binaries. Works on macOS (Apple Silicon / Intel),
# Linux (x86_64 / arm64), and WSL2 / Windows with Docker installed.
#
# Examples:
#   ./scripts/run-in-docker.sh doctor
#   ./scripts/run-in-docker.sh prove --project /workspace --output /workspace/results/docker
#   ./scripts/run-in-docker.sh audit --project /workspace --jobs 1 --timeout 60
#   TAMARIUM_REBUILD=1 ./scripts/run-in-docker.sh doctor

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
IMAGE_NAME="${TAMARIUM_DOCKER_IMAGE:-tamarium:local}"
WORKSPACE_DIR="${TAMARIUM_WORKSPACE:-$(pwd)}"
# Docker takes a relative path for the name of a volume, and creates a missing directory as root.
if ! WORKSPACE_DIR="$(CDPATH='' cd -- "${WORKSPACE_DIR}" 2>/dev/null && pwd)"; then
  echo "tamarium: TAMARIUM_WORKSPACE is not a directory: ${TAMARIUM_WORKSPACE:-}" >&2
  exit 1
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "tamarium: docker is not installed or not on PATH." >&2
  exit 1
fi

if [[ "${TAMARIUM_REBUILD:-0}" == "1" ]] || ! docker image inspect "${IMAGE_NAME}" >/dev/null 2>&1; then
  echo "Building ${IMAGE_NAME} (linux/amd64)..." >&2
  docker build --platform linux/amd64 -t "${IMAGE_NAME}" "${REPO_ROOT}"
fi

if [[ $# -eq 0 ]]; then
  set -- doctor
fi

# Without this, results in the workspace would belong to root. A rootless engine
# already maps the container's root to the calling user.
user_args=()
if security="$(docker info --format '{{.SecurityOptions}}' 2>/dev/null)" &&
  [[ "${security}" != *rootless* ]]; then
  user_args=(--user "$(id -u):$(id -g)" -e HOME=/tmp)
fi

exec docker run --rm \
  --platform linux/amd64 \
  ${user_args[@]+"${user_args[@]}"} \
  -v "${WORKSPACE_DIR}:/workspace" \
  -w /workspace \
  "${IMAGE_NAME}" \
  "$@"
