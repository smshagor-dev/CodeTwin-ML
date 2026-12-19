[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $PythonBase,
    [string] $Vul4PyRoot = (Join-Path $PSScriptRoot '..\..\.lab\vul4py'),
    [string] $OutputDir = (Join-Path $PSScriptRoot '..\..\.lab\images')
)

$ErrorActionPreference = 'Stop'
$pin = 'f80f861012cb7b7cfeca7323be51d33e72eaf8f3'
if ($PythonBase -notmatch '@sha256:[0-9a-f]{64}$') {
    throw 'PythonBase must be a verified repository@sha256:<64 hex digest>; tags are forbidden.'
}
if (-not (Test-Path (Join-Path $Vul4PyRoot '.git'))) { throw "Missing Vul4Py checkout: $Vul4PyRoot" }
$head = (git -C $Vul4PyRoot rev-parse HEAD).Trim()
if ($head -ne $pin) { throw "Unexpected Vul4Py HEAD: $head" }
New-Item -ItemType Directory -Force $OutputDir | Out-Null
$context = Join-Path $OutputDir 'runner-context'
if (Test-Path $context) { Remove-Item -LiteralPath $context -Recurse -Force }
New-Item -ItemType Directory -Force $context | Out-Null
Copy-Item -LiteralPath $Vul4PyRoot -Destination (Join-Path $context 'vul4py') -Recurse
$deps = Join-Path $OutputDir 'dependencies'
if (-not (Test-Path (Join-Path $deps 'micromamba'))) {
    throw "Missing reviewed offline dependency: $deps\micromamba"
}
Copy-Item -LiteralPath $deps -Destination (Join-Path $context 'dependencies') -Recurse
$tag = 'codetwin/vul4py-runner:' + $pin.Substring(0,12)
docker build --network=none --pull=false --no-cache `
  --build-arg "PYTHON_BASE=$PythonBase" --build-arg "VUL4PY_COMMIT=$pin" `
  -f (Join-Path $PSScriptRoot 'Dockerfile.vul4py-runner') -t $tag $context
$inspect = docker image inspect $tag | ConvertFrom-Json
$record = [ordered]@{
    vul4py_commit = $pin
    base_image = $PythonBase
    local_image_id = $inspect.Id
    repo_digests = @($inspect.RepoDigests)
    created = $inspect.Created
    command = "docker build --network=none --pull=false --build-arg PYTHON_BASE=$PythonBase --build-arg VUL4PY_COMMIT=$pin"
}
$record | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $OutputDir 'vul4py-runner-image.json') -Encoding UTF8
Write-Output ($record | ConvertTo-Json -Depth 5)
