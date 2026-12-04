#!/usr/bin/env bash
# Native package acceptance on an isolated Linux CI runner; not a signed release.
set -euo pipefail
repo="$(cd "${1:?repository root required}" && pwd)"
shopt -s nullglob
bundles=("$repo"/target/release/bundle/deb/*.deb)
[[ "${#bundles[@]}" -eq 1 ]] || { echo "Expected exactly one DEB package" >&2; exit 1; }
bundle="${bundles[0]}"
package="$(dpkg-deb -f "$bundle" Package)"
[[ "$package" =~ ^[a-z0-9][a-z0-9+.-]+$ ]] || exit 1
fixture="$repo/fixtures/typescript-basic"
[[ -d "$fixture" ]] || exit 1
if dpkg-query -W -f='${Status}' "$package" 2>/dev/null | grep -q '^install ok installed$'; then
  echo "Runner already contains $package" >&2
  exit 1
fi
work="$(mktemp -d)"
cleanup() {
  local result=$?
  trap - EXIT
  if dpkg-query -W -f='${Status}' "$package" 2>/dev/null | grep -q '^install ok installed$'; then
    sudo dpkg --purge "$package" || result=1
  fi
  rm -rf -- "$work"
  exit "$result"
}
trap cleanup EXIT
sudo apt-get install -y --no-install-recommends "$bundle"
app=/usr/bin/codetwin-desktop
dpkg-query -L "$package" | grep -Fx "$app"
[[ -x "$app" ]]
mkdir -p "$work/config" "$work/data" "$work/cache"
export XDG_CONFIG_HOME="$work/config" XDG_DATA_HOME="$work/data" XDG_CACHE_HOME="$work/cache"
timeout 120 "$app" --release-smoke "$fixture" "$work/smoke.sqlite3"
[[ -s "$work/smoke.sqlite3" ]]
# A visible window, not merely a successful linker invocation.
xvfb-run -a bash -euo pipefail -c '
  export GDK_BACKEND=x11
  "$1" >"$2/gui.log" 2>&1 &
  pid=$!
  trap "kill $pid 2>/dev/null || true; wait $pid 2>/dev/null || true" EXIT
  for i in $(seq 1 40); do
    kill -0 "$pid" || { cat "$2/gui.log"; exit 1; }
    if xdotool search --onlyvisible --name "^CodeTwin ML$" >/dev/null 2>&1; then
      echo "PASS visible CodeTwin ML window"
      exit 0
    fi
    sleep 1
  done
  cat "$2/gui.log"
  echo "No visible CodeTwin ML window before timeout" >&2
  exit 1
' _ "$app" "$work"
sudo dpkg --purge "$package"
if dpkg-query -W -f='${Status}' "$package" 2>/dev/null | grep -q '^install ok installed$'; then
  echo "Package still installed after purge" >&2
  exit 1
fi
echo "PASS DEB install, fixture indexing, visible GUI, and uninstall"
