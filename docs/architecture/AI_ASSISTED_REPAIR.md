# AI-assisted repair (initial integration)

A local-model proposal is not an applied or verified repair. The Repair Lab now
allows the operator to select 1–4 indexed source files, provide an objective,
and explicitly authorize local inference. The selected snapshots are checked
against indexed hashes, bounded to 8 KB total, and sent only through the local
provider. The response is strict JSON with exact file identities and base
hashes; out-of-scope, stale, duplicate, empty and unchanged replacements are
rejected. The entire draft is staged in a single SQLite transaction after
rechecking the snapshots. No source files are changed by inference.

Load the live hash-verified base and review each patch preview and complete original/proposed source, then explicitly approve the exact persisted
replacement records. Applying the approved plan remains a separate operator
action using the existing transactional repair engine and backup history.
Existing static re-index/verification is not proof of functional correctness.

Remaining before autonomous repair is complete: trusted sandbox build/lint/test integration and evidence binding, failure-driven
bounded retries with renewed approval per changed patch, automatic rollback on
validation failure, cancellation, recovery and end-to-end testing. Do not
represent this initial integration as a verified autonomous repair agent.
