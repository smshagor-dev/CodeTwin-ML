[CmdletBinding()]
param([Parameter(Mandatory = $true)] [string] $Image)
$ErrorActionPreference = 'Stop'
if ($Image -notmatch '@sha256:[0-9a-f]{64}$') { throw 'Smoke tests require a digest-pinned image reference.' }
docker image inspect $Image | Out-Null
docker run --rm --pull=never --network=none --read-only --tmpfs /tmp:rw,noexec,nosuid,size=32m `
  --cpus=1 --memory=256m --memory-swap=256m --pids-limit=64 `
  --cap-drop=ALL --security-opt no-new-privileges:true --user 65534:65534 `
  $Image sh -c 'test "$(id -u)" = 65534 && test -z "${DOCKER_HOST:-}" && test ! -e /var/run/docker.sock && git --version && python --version'
