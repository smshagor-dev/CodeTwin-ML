# Draft protocol amendment: Windows Docker Desktop lab

Status: **draft for independent review; not authorized for benchmark execution**.

## Proposed scope

This amendment permits the existing Windows Docker Desktop Linux runtime to be
used for a bounded pilot only if an independent reviewer accepts the safeguards
below. It does not replace the registered disposable-host-VM requirement for
confirmatory RQ1–RQ4 claims.

## Equivalence assessment

| Requirement | Disposable Linux VM | Docker Desktop candidate | Decision |
|---|---|---|---|
| Separate host boundary | Dedicated disposable VM | Shared Windows host with WSL2/Hyper-V backend | Not equivalent |
| Offline execution | VM network disconnected | Container `--network=none`; host daemon remains connected | Partial |
| Filesystem boundary | VM-owned lab disk | Read-only explicit bind mounts; daemon/kernel trusted | Partial |
| Process/capability limits | VM plus container limits | Container limits verified by smoke test | Partial |
| Credentials/production data | Not present in VM | No mounts/socket/secrets permitted | Equivalent only if audited |
| Image immutability | Reviewed digest-pinned image | Local digest-pinned image `sha256:992af5...` | Equivalent for image identity |
| Independent host attestation | Operator/VM evidence | Not available from runner | Not equivalent |

The original protocol explicitly says Docker is defense-in-depth, not a VM-level
security boundary. Therefore this amendment cannot authorize confirmatory
publication claims. At most, it can authorize an exploratory pilot after review,
with every result labeled Docker-Desktop-hosted and excluded from confirmatory
statistics if the reviewer requires the VM boundary.

## Mandatory safeguards

1. Use only the pinned local image in `container-provenance-2026-12-19.json`;
   reject tags and `--pull`.
2. Keep the 98 prepared workspaces outside image build contexts and mount only a
   single reviewed case read-only; outputs stay in a separate non-source path.
3. Use `--network=none`, read-only root, UID 65534, no capabilities, no-new-
   privileges, CPU/memory/PID limits, and no Docker socket or credential mounts.
4. Run sequentially (`JOBS=1`), check free disk before each case, preserve raw
   logs/XML/receipts, and never overwrite an existing result directory.
5. Reviewer must inspect the oracle source, benchmark license record, source
   revisions, image digest, Docker command line, and host data-separation plan.
6. Any daemon error, timeout, mutation, unexpected exit code, or isolation
   uncertainty is `unavailable`, never a safe or unsafe research verdict.

## Approval record required before execution

An independent reviewer must provide a separately held decision naming the
approved image digest, pilot case set, allowed output location, resource limits,
and whether Docker Desktop evidence may be exploratory only. This repository
does not contain or fabricate that approval. Until it exists, no vulnerable
benchmark workload may run.
