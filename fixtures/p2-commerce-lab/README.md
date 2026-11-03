# Synthetic P2 commerce lab

This lab binds only to `127.0.0.1`. All identities, orders, credits and credentials are synthetic. State lives only in memory. There are no payment providers, external requests or real customer records.

Start the vulnerable backend:

```sh
python fixtures/p2-commerce-lab/server.py
```

In the native desktop, open **Adversarial P2**, load `contract.json`, confirm authorization, discover routes and approve the synthetic state-changing plan. The hidden `/legacy/cashback` route is exposed through source intelligence and JavaScript but omitted from the OpenAPI contract. P2 verifies cashback before settlement and duplicate reward credit using independent `/state` reads. The admin workflow and cross-tenant boundary stay protected.

For the command-line demonstration:

```sh
cargo run -p web-security-testing --example p2_commerce -- --approved
```

Stop the server, restart it with `--fixed`, then prepare a fresh desktop session or rerun the CLI. The corrected backend rejects unpaid, duplicated and invalid-state operations. Findings should be empty and every case should pass.

```sh
python fixtures/p2-commerce-lab/server.py --fixed
cargo test -p web-security-testing --test adversarial_lab -- --nocapture
```

The contract includes synthetic bearer tokens solely for this loopback fixture. For another owned local/staging system, supply its owner-approved synthetic identities, explicit permissions, operation payloads, state readback endpoint and invariants. Do not reuse real-user or production credentials.

Discovery combines the existing bounded crawler (HTML navigation, JavaScript and OpenAPI), indexed source-route seeds and owner-captured browser navigation/network seeds. A browser recorder and authenticated browser-session capture are not part of this first slice. Labels such as `possibly_undocumented` and `privileged_candidate` are hints, not vulnerability findings.

## P2.3 business-logic and authorization lab

`p23-contract.json` adds seven synthetic identities (anonymous, two regular users, cross-tenant, privileged support, admin, expired session), an object-owned profile route, and cashback, refund-approval and admin workflows. Start the secure P2.3 backend, or toggle individual defects:

```sh
python fixtures/p2-commerce-lab/server.py --p23
python fixtures/p2-commerce-lab/server.py --p23 --vuln unsettled_cashback,approval_skip,race
```

Available defects: `admin_open`, `tenant_open`, `bola_open`, `unsettled_cashback`, `duplicate_reward`, `refund_open`, `approval_skip`, `order_open`, `race`, `oracle_down`. After a desktop run, **Independently reproduce & analyze** re-executes failed cases in a fresh synthetic namespace; only reproduced failures become `Confirmed`. Unreproduced ones stay `Potential`, and missing state evidence is `Inconclusive`, never `Passed`. The concurrency check fires at most the contract's `scope.concurrency` (≤ 8) identical synthetic requests per round, for up to 3 rounds, and judges results only by owner invariants on the `/state` oracle.

The same 18 scenarios run against an in-process lab in CI:

```sh
cargo test -p web-security-testing --test p23_intelligence_lab -- --nocapture
```

Inferred invariants (from prerequisites and replay) are shown separately as unconfirmed hypotheses and never produce findings on their own. Remediation suggestions trace browser action → route → source handler → policy → workflow → state, require human approval, and count as fixed only when an independent retest passes.

Execution requires exact same-origin scope, a digest-bound unexpired approval and explicit synthetic-sandbox consent for mutations. Credentials and request payloads remain in memory; stored plans omit payloads. Reports retain deterministic case IDs, operation plans, response/state SHA-256 digests, timestamps, impact, confidence and skipped/inconclusive reasons. Reproduce a case using the original owner contract and `<session-id>-<case-id>` as its synthetic resource ID. Sessions are single-use. Interrupted runs never automatically replay.
