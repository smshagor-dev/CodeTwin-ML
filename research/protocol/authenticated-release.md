# Authenticated release and one-use authorization — 2026-11-24

## Scope and experimental identity

The original P4 and P3+ implementations are frozen. The new `p4_authenticated` decision is the conjunction of P4's pinned digest checks and P3+'s four role-bound Ed25519 signatures and independent workflow checks. Any rejection takes priority over missing evidence; only two verified decisions yield verified. This is an engineering composition, not a demonstrated novel algorithm. The existing qualification string describes external anchor custody and oracle assumptions; signatures do not make the actual lab independent.

The separate `ReleaseLedger` provides the same one-use authorization wrapper for both authenticated P4 and the strong signed comparator. A trusted coordinator explicitly provisions a database for one policy and preregisters a nonce, case identity, source commit, role-key digest and expiration before evidence is produced. A successful authorization verifies the policy inputs, then atomically checks and consumes the matching unexpired nonce with SQLite BEGIN IMMEDIATE and synchronous FULL. The row stores a canonical digest of the decision inputs. Invalid or incomplete evidence cannot consume a valid run. An unissued, expired, mismatched or consumed nonce cannot yield a new verified authorization. SQL errors are raised, not mapped to successful decisions. Explicit provisioning refuses to overwrite an existing ledger; routine access does not recreate missing files.

The comparison must use separate ledgers with equivalent preregistration and run identity. Pure/stateless decision replay remains separate from stateful release authorization: repeated analysis must never consume an experimental run. The original v2 assembler does not admit the new stateful variant. It requires a separately designed independently pinned issuance/event transcript before reproducible matched analysis.

## Executed local checks

Python 3.13.5, SQLite 3.46.1, cryptography 46.0.4. Isolated subset workspace, not the full repository checkout. The existing assurance and signed-reference source blob identities were checked against GitHub (f91c2fce82500c4c84098014a24d60838a92a1fe and 4a66bb3c42726fa8b4024fabd262079a0d7a0eea). New implementation and test files were executed locally and their subsequently committed Git blob hashes match:

- research/tools/authenticated_release.py: dbb419e8320117c44e74645ff831c728cbe4d219
- research/tests/test_authenticated_release.py: 57e837e504c1a2345ef45ea1aa320fa4947d2ead

```bash
python -m unittest research.tests.test_authenticated_release -v
```

Observed: **10/10 tests passed**, 0.144 s for this local test invocation (not a performance benchmark). Sixteen simultaneous authorization attempts using eight worker threads yielded one verified authorization and fifteen already-consumed rejections. Other tests covered reopening the ledger, duplicate/unissued nonce, expiration at consumption, key substitution with valid attacker-controlled fixture signatures, cross-run/commit signature mismatch, within-bound application timestamp tampering, incomplete signature handling, missing database/policy mismatch, and equivalent replay protection for P3+. The tests use fresh ephemeral fixture keys and synthetic claims. CI already pins cryptography 46.0.4 and includes research unittest discovery; full hosted CI is not established by these results.

## Limitations and research decision

- Assumes a trusted issuance API, trusted coordinator clock, protected durable local SQLite storage and independent role-key custody. It does not defend against filesystem deletion/rollback by a privileged adversary, clock rollback, compromised signers, malicious issuance, or distributed ledger replication.
- The test checks reopening a database and concurrent threads; process crash, power loss, multiprocess, disk-full and rollback-recovery durability were not exercised.
- Atomic nonce consumption is not an exactly-once external release side effect. A crash after database commit and before delivery can lose the response; no deployment integration exists.
- Authentication and nonce consumption are existing techniques. P3+ receives identical replay protection to avoid giving the candidate an unfair advantage. Adding digest checks to signatures may add no new security under some trust models, and can reduce availability if a separate anchor channel is absent. A superiority claim is not justified.
- These are engineering verification results, not vulnerability experiments or independent research observations. Do not increase the empirical sample count using test cases or concurrent attempts. Stop expanding unmeasured control variants: the critical remaining dependency is real independently audited Vul4Py cases, original P0 receipts, lab access, full regression execution and frozen confirmatory design.
