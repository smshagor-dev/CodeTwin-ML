#!/usr/bin/env bash
set -euo pipefail
if [ -z "${CODETWIN_RELEASE_BG:-}" ]; then
  CODETWIN_RELEASE_BG=1 nohup "$0" >/dev/null 2>&1 </dev/null &
  exit 0
fi
cd "$(dirname "$0")/.."
git status --short --branch
npm run release:build
npm run release:collect
git status --short --branch
echo "v2.0.0 release artifacts are under release/v2.0.0/windows/x64"

if command -v xdg-open >/dev/null 2>&1; then
  installer=$(find release/v2.0.0 -type f \( -name '*.AppImage' -o -name '*.deb' -o -name '*.rpm' \) -print -quit)
  if [ -n "${installer:-}" ]; then
    xdg-open "$installer"
  else
    echo "No Linux installer found; setup was not launched."
  fi
fi
