#!/usr/bin/env bash
# Manual/legacy helper. Managed push delivery uses the admin Agent images UI/API
# and stores a verified archive in the orchestrator's configured image directory.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  printf 'Usage: %s <image:tag> <ssh-target>\n' "$0" >&2
  exit 2
fi

docker save "$1" | gzip | ssh "$2" 'gunzip | docker load'
