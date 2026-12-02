#!/usr/bin/env sh
set -eu
repo_root="$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)"
docker build -f "$repo_root/docker/analyzer/Dockerfile" -t aegis-static-analyzer:latest "$repo_root"
