#!/bin/bash
set -euo pipefail
if [ -z "${CODETWIN_RELEASE_BG:-}" ]; then
  CODETWIN_RELEASE_BG=1 nohup "$0" >/dev/null 2>&1 </dev/null &
  exit 0
fi

cd "$(dirname "$0")/.."

git status --short --branch
npm run tauri -- build --bundles dmg,app

VERSION="2.0.0"
OUT="release/v${VERSION}/macos"
mkdir -p "$OUT"
find target/release/bundle -type f \( -name '*.dmg' -o -name '*.app.tar.gz' \) -print0 | while IFS= read -r -d '' artifact; do
  cp -R "$artifact" "$OUT/"
done
(cd "$OUT" && shasum -a 256 * > SHA256SUMS.txt)

echo "CodeTwin-ML v2.0.0 macOS release build completed."
installer=$(find "$OUT" -type f -name '*.dmg' -print -quit)
if [ -n "${installer:-}" ]; then
  open "$installer"
else
  echo "No DMG found; setup was not launched."
fi
