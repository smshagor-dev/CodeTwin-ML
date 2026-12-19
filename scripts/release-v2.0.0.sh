#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
git status --short --branch
npm run release:build
npm run release:collect
git status --short --branch
echo "v2.0.0 release artifacts are under release/v2.0.0/windows/x64"
