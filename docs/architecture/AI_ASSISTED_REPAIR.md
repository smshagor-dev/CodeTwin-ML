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

After application, create and approve a strict QA test plan against the patched project in Testing/QA. Repair Lab binds its approved manifest to every applied patch file, executes through the existing sandbox, persists the QA run and manifest, and can restore verified backups on a non-pass only with separate explicit permission. A recognized failed test plus completed rollback permits a new local-model draft with bounded failure excerpts, original source scope, and at most three persisted attempts per lineage. Every new patch needs its own review, approval, application, and QA approval. Inconclusive outcomes are not passes and do not authorize a retry automatically.

Remaining: broader source context, sandbox commands for non-Cargo projects, filesystem-level interrupted rollback recovery and end-to-end compile/runtime validation. QA passing is not full semantic/security assurance. The validation receipt can remain running or rollback pending if the process is interrupted; manual review is required. No claim of tested production readiness.

AI-generated drafts cannot use the legacy generic approval command. Final repair verification requires a persisted passing sandbox verdict for the applied patch, and the desktop command rechecks the full approved project manifest. A retry refuses changed proposal records after rollback.

## Restart and attempt integrity

Schema 90 seals AI-generated replacement records and prevents another application or approval of a consumed attempt, including after rollback. Startup reconciles interrupted repair QA receipts to inconclusive and associated running QA records to infrastructure error. Already completed rollback is reconciled from application history. Pending or uncertain rollback is displayed for operator review, not replayed automatically on startup. Explicit manual rollback records the restored state using the existing hash-checking engine. This does not constitute filesystem crash-atomic rollback for every possible interruption point.

## Cargo build/lint stages (schema 91)
The strict sandbox now admits exactly `cargo build --offline --locked --manifest-path Cargo.toml` and `cargo clippy --offline --locked --manifest-path Cargo.toml -- -D warnings`, with explicitly trusted hash-pinned Cargo/runtime roots. The repair application, command, full project manifest, external read surface and bounded exit/output evidence are stored in independent, single-use receipts; build/lint never populate test verdicts. Both stages must pass for Cargo projects on the same manifest as the approved tests. Unsupported platform, missing dependencies/lockfile, failed sandbox setup or interruption never create a pass. No general shell execution. Requires real Windows LPAC toolchain validation; offline Cargo caches/runtime support may need additional engineering.

Repair Workspace exposes independent plan preparation, exact command/hash review and explicit execution buttons. Bounded Cargo failure diagnostics can feed the existing correction lineage only after the user restores verified backups and re-indexes. A nonzero Cargo exit is not necessarily a code defect; it may reflect missing offline dependencies or runtime support. Build/lint and sandbox test rollback each require independent authorization; explicit manual rollback also remains available. Windows runtime testing and broader language support remain outstanding.

Schema 92 stores explicit per-stage rollback authorization and separate rollback receipts; non-pass can automatically invoke the verified backup engine when the user opted in. Restart never replays a command or performs new file writes; completed rollback or passing command receipts are reconciled, otherwise operator review is required. Manual rollback is still available. These paths are not yet proven on a real Windows sandbox.

## Indexed repository context (schema 93)
Discovery ranks active indexed path and symbol matches, local imports, hash-matched semantic imports/references and conservative cross-language/service boundary hints. It caps query terms, seed anchors, candidate counts and returned suggestions. No source bytes or inference are used by discovery. Operators select up to four editable files (8 KB combined) plus up to four reference-only excerpts (1 KB each), explicitly review indexed SHA-256 values, and authorize inference. The backend checks project scope and hashes before reading; only editable sources are eligible for replacements. A context receipt persists source roles, hashes, sent byte counts and line windows plus serialized payload digest. New retries reuse the exact original scope and require fresh consent; legacy attempts without receipts must start a new reviewed repair. This is bounded one-hop retrieval, not exhaustive whole-repository semantic understanding.

## Additional language checks (schema 94)
Python changed-source syntax compilation (`python -I -S -B -c` fixed script, compile only, no import/execution of project source) and isolated Ruff lint (`ruff check --isolated --no-cache --` exact changed files), plus root-module Go build (`go build -mod=readonly -o ../artifacts/go-build/ ./...`) and Go vet (`go vet -mod=readonly ./...`) are typed sandbox actions. They share the original manifest/approval/rollback controls but use separate immutable language receipts so Cargo evidence cannot satisfy them. Go builds write only to sandbox artifacts. Dependencies must already be available to the isolated environment; unsupported toolchains fail closed. Python syntax/lint coverage is changed files only, not a full project build; Go scope is root module only. Windows LPAC execution for these actions is not yet demonstrated. JavaScript/TypeScript/PHP dedicated build/lint remains pending.

Correction context prioritizes diagnostic-mentioned paths within the original approved edit scope; it never broadens permission. Go validation rejects changed files under nested modules and disables host Go workspace/config and toolchain downloads in the LPAC environment. Root-module build/vet follows the selected Go toolchain's build constraints, not every possible build tag or target platform. Rust planner and repository context regression tests added; compile and Windows execution still require CI/runtime validation.

## Web language validation (schema 95)
Fixed Node syntax checks per changed JS/MJS/CJS file, fixed-rule ESLint (no project config), TypeScript parser and no-emit compiler checks (root tsconfig.json, all changed TS/TSX/MTS/CTS sources must belong to the compiler program), and PHP syntax lint are integrated with independent immutable receipts, approved manifests and separately authorized rollback. Node-based ESLint and TypeScript require a trusted portable runtime with sibling node_modules/eslint and node_modules/typescript; no package download or arbitrary package scripts. PHP multi-file success requires an explicit success record for every target. JSX, PHPStan, framework builds, nested tsconfigs and missing dependencies are not supported as full verification. Tests are still separate. Windows runtime validation pending.

Production CI changes: root and desktop Vite are pinned to the same existing lockfile version (8.3.7), eliminating the incompatible root Vite 6 resolution for plugin-react. The lexical scanner's pattern and synthetic fixture reconstruct the same key marker at runtime; tracked secret scanning is unchanged. An independent focused repair-agent compile/test CI job leaves repository-wide formatting, clippy, tests, and Windows QA checks intact. JSX fails closed rather than relying on unrelated tests. npm ci and complete CI must confirm these changes.
