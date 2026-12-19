[CmdletBinding()]
param([Parameter(Mandatory = $true)] [string] $Image)
$ErrorActionPreference = 'Stop'
if ($Image -notmatch '@sha256:[0-9a-f]{64}$') { throw 'Smoke tests require a digest-pinned image reference.' }
docker image inspect $Image | Out-Null
$common = @('--rm','--pull=never','--network=none','--read-only','--tmpfs','/tmp:rw,noexec,nosuid,size=32m',
  '--cpus=1','--memory=256m','--memory-swap=256m','--pids-limit=64',
  '--cap-drop=ALL','--security-opt','no-new-privileges:true','--user','65534:65534',$Image)
docker run @common id -u
if ($LASTEXITCODE -ne 0) { throw 'Container user smoke test failed.' }
docker run @common test ! -e /var/run/docker.sock
if ($LASTEXITCODE -ne 0) { throw 'Docker socket is visible in container.' }
docker run @common git --version
if ($LASTEXITCODE -ne 0) { throw 'Git smoke test failed.' }
docker run @common python --version
if ($LASTEXITCODE -ne 0) { throw 'Python smoke test failed.' }
docker run @common /usr/local/bin/micromamba --version
if ($LASTEXITCODE -ne 0) { throw 'Micromamba smoke test failed.' }
