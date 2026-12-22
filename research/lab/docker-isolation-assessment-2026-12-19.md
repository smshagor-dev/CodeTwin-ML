# Docker Desktop isolation assessment

The local Docker Desktop Linux runtime successfully enforced the container-level
controls exercised by `smoke_test.ps1`: digest-pinned local image, `--network=none`,
read-only root, non-root UID 65534, dropped capabilities, no-new-privileges,
CPU/memory/PID limits, and no Docker socket.

This is a benign smoke-test assessment only. It does **not** satisfy the registered
requirement for a disposable host VM: Docker Desktop's WSL2/Hyper-V backend remains
part of the Windows host, and the runner cannot independently attest daemon/kernel
isolation. No Vul4Py case, upstream scan, oracle, repair, or policy experiment was
executed. A protocol amendment and independent review would be required before
using Docker Desktop as the sole host boundary; otherwise execution remains blocked
until an authorized disposable Linux VM is available.
