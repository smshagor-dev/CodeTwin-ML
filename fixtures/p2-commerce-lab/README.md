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

Execution requires exact same-origin scope, a digest-bound unexpired approval and explicit synthetic-sandbox consent for mutations. Credentials and request payloads remain in memory; stored plans omit payloads. Reports retain deterministic case IDs, operation plans, response/state SHA-256 digests, timestamps, impact, confidence and skipped/inconclusive reasons. Reproduce a case using the original owner contract and `<session-id>-<case-id>` as its synthetic resource ID. Sessions are single-use. Interrupted runs never automatically replay.
