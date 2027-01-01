# Approval-gated web security expansion

## Release boundary

This is an incremental engineering effort, not a claim of exhaustive vulnerability detection, OWASP WSTG compliance, or production-ready general-purpose penetration testing. The live desktop scanner and manual workbench require fresh HTTPS proof for one exact public origin; the proof expires after 24 hours. Generic live active checks use read-only methods. The separate owner-defined synthetic local/staging contract engine remains the location for explicitly approved mutations. Scope, DNS pinning, redirect handling and request limits remain enforced in the native transport. Proof is checked at scan/retest start; synthetic staging discovery, execution, reproduction, concurrency, relationship checks and remediation verification also require current origin proof. The autonomous browser pipeline now gates the initial browser phase, HTTP/contract handoffs and approved synthetic execution against the same exact scope and fresh proof for public targets. Local browser assessments remain literal-loopback only. Staging is restricted to public HTTPS, one exact origin, synthetic confirmation and a maximum 30-second transport timeout. Local synthetic testing requires a literal single loopback origin. The Scan Authorization panel now permits explicit proof revocation with challenge rotation. An in-progress verification using the old token cannot restore the record. New phase/start checks fail until a fresh proof is verified; stopping an already-running phase still requires its cancellation action. Continuous revocation of a running scan is not yet implemented.

The HTTP workbench takes an explicit authorization confirmation, prepares immutable request controls and returns a five-minute, single-use plan. The native executor consumes the approved digest, rechecks proof, sends one HTTPS request (up to three for the JWT fixture profile) without automatic retries/redirects, and retains only response metadata in memory. It does not expose raw body, cookies or arbitrary headers. A disposable test bearer credential may be bound to a query-free HTTP GET/HEAD plan via a private token digest and resubmitted at execution. The raw credential is never kept in the plan registry or receipt. Authenticated body hashes are omitted. Discarding a review removes its pending entry. Modern TLS profiles require a single query-free HEAD at an exact TLS 1.2 or TLS 1.3 version with normal trust/hostname verification; a failed connection is inconclusive, not proof of disabled TLS. A body hash is for comparison, not a security verdict; truncated bodies are explicitly inconclusive.

The JWT runtime profile requires an owner-provided valid and known-invalid compact synthetic JWT and a query-free GET endpoint returning the exact synthetic marker in its JSON codetwin_fixture field. It compares valid, anonymous and negative responses, stops when a prerequisite control is inconclusive, and rechecks authorization before each additional request. It does not generate or modify tokens, cryptographically validate them, or infer the reason a negative token was rejected.

OIDC discovery review and GraphQL root visibility are limited profiles on this same approved workbench. OIDC reads only the operator-supplied discovery document. GraphQL sends one fixed shallow read-only root-schema query. Neither claims successful authentication, authorization, arbitrary operation coverage, token validation or confirmed exploitability.

## Implementation and remaining acceptance criteria

| Requested work | Current branch scope | Remaining work before calling it complete |
|---|---|---|
| Manual HTTP workbench | Read-only GET/HEAD/OPTIONS, typed Accept, optional disposable bearer (query-free GET/HEAD), approval receipt, bounded metadata comparison | Other authenticated request contexts, synthetic body replay, persistent redacted request history, in-flight cancellation |
| Intercepting proxy | Existing supervised Chromium transport; approved single-destination loopback fixture observer, capped response and denied CONNECT/credential forwarding | General capture/interception/replay workflow, TLS isolation, rich history and desktop UX; no arbitrary forwarding |
| GraphQL | Shallow fixed root-schema GET; conservative metadata classification | Owner-provided operation contracts, identity/object policy checks, depth/complexity limits and isolated negative controls |
| OAuth/OIDC | Approved discovery document inspection plus local synthetic authorization-code flow, redirect refusal, state matching and S256 PKCE negative control | Desktop integration, real owner-controlled provider fixtures, OIDC nonce/signature/issuer/audience, token lifecycle and identity lab coverage |
| JWT runtime | Approved synthetic positive/anonymous/owner-provided negative fixture check; no token persistence or body fingerprint | Independent signature, issuer, audience and expiry enforcement fixtures, cryptographic validation, repeated runtime acceptance tests |
| WebSocket | Browser exploration records/blocks unsupported live flows; local-only approved positive/negative origin handshake with protocol response validation | Desktop integration, authenticated session, owner-supplied synthetic messages and per-message authorization tests |
| File upload | Existing source and business logic review; local-only multipart validation fixture for declared media type, extension and size policy | Desktop integration, content decoding, authorization, safe storage/retrieval, cleanup and independent evidence; never upload executable payloads to live production |
| API fuzzing | Existing bounded parameter/malformed-input detectors; deterministic local-only schema fixture runner with positive control, boundary/type/required/enum checks, approved digest and capped request count | Comprehensive OpenAPI operation coverage, richer schema constraints and nesting, live desktop integration, independent response and state oracles |
| TLS | Existing HTTPS trust and bounded network checks; approved exact TLS 1.2 or 1.3 negotiation with standard trust and hostname validation | Cipher/certificate/time/chain evidence and independent protocol controls against owner-controlled lab endpoints; keep validation distinct from exhaustive configuration claims |
| Unified orchestration | Existing browser to anonymous durable GET handoff; explicit guided/identity workflows; exact-origin and proof checks at browser start, HTTP/contract handoffs and approved contract execution | Unified evidence and recovery, shared continuous authorization/cancellation across separately durable phases, independent native end-to-end acceptance |
| WSTG | Family-level matrix below plus versioned 96-ID ledger, partial mechanism mapping, optional local fixture receipt shape checks | Applicability and independent per-test execution evidence, comprehensive reproducible positive/negative controls and measured coverage |
| Vulnerability detection | Bounded active/passive detection, policy/state-oracle labs, improved access-probe accounting | Calibrated precision/recall, false positive/negative evaluations, per-family evidence quality, adversarial regression suite and fresh native CI |

## OWASP WSTG v4.2 coverage map (family-level only)

Reference: https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/

This matrix tracks supported mechanisms, not compliance or per-test execution. No failure to find evidence proves absence of vulnerabilities.

| Family | Available evidence mechanisms | Unvalidated or missing |
|---|---|---|
| Information gathering | HTTP/HTML/JS/OpenAPI/source route inventory, Chromium observation | Comprehensive application inventory and authenticated discovery |
| Deployment/configuration | Passive HTTP headers, bounded service/DNS/TLS observations, source review | Comprehensive infrastructure and deployment configurations |
| Identity management | Owner-supplied synthetic roles/tenants and explicit policies | Account lifecycle, recovery and identity provider workflows |
| Authentication | Provided test sessions and OIDC metadata observation | End-to-end login, MFA, OAuth/OIDC flow and token validation |
| Authorization | Explicit object and relationship policies, synthetic owner contracts | General API/object coverage and full user-defined authorization matrices |
| Sessions | Cookie/header observations and distinct identity comparisons | Full lifecycle, logout and rotation tests |
| Input validation | Bounded SQL, XSS reflection, redirect, traversal/SSRF/template and malformed-input indicators | Stored/DOM XSS, exhaustive contextual input testing, schema-derived fuzzing |
| Error handling | Passive disclosure and repeatable error comparisons | Framework/application-specific error oracles |
| Cryptography | HTTPS transport checks, bounded certificate observation | Comprehensive TLS and application crypto evaluation |
| Business logic | Owner-defined synthetic state oracles and concurrency labs | Full bespoke workflow coverage, file upload lab, payment-specific contracts |
| Client-side | Chromium observation, scoped navigation, reflection classification | Full DOM/client messaging, WebSocket and browser-specific behavior |

## Local API input validation fixture runner

`scripts/security/api_contract_fixtures.py` is a standard-library developer harness, not a desktop or live-target scanner. Define a literal loopback URL under `/__codetwin_fixture__/` served by an isolated validation-only test endpoint, an explicit flat object schema and a disposable valid baseline. Supported scalar types are string, integer and boolean, with bounded length, numeric, enum and required constraints. Unsupported schemas fail closed. The runner reports omitted cases rather than implying full coverage.

Prepare and review the plan with `python3 scripts/security/api_contract_fixtures.py contract.json`. To authorize that exact local run, use `python3 scripts/security/api_contract_fixtures.py contract.json --approve-digest REVIEWED_DIGEST`. The digest is recomputed before any network I/O; no redirects, retries, credentials, discovered URLs, executable payloads or remote hosts are supported. A failed or partial baseline stops the sequence. A 2xx negative response or 5xx merits review and does not prove a vulnerability.

The related `scripts/security/file_upload_fixtures.py` takes a literal-loopback dedicated validation-only fixture route, a declared maximum file size (16–8192 bytes) and `validation_only_confirmed: true`. It plans four benign multipart cases: valid text, non-allowed declared type, non-allowed extension and one-byte-over-limit text. It uses generated in-memory ASCII rather than reading or storing files. Review the plan before passing `--approve-digest`. This intentionally does not test executable content, storage/retrieval, or arbitrary production uploads.

The `scripts/security/websocket_origin_fixtures.py` developer harness accepts a dedicated loopback fixture route, its declared allowed HTTP(S) origin and synthetic-data confirmation. Review the digest to authorize at most two RFC 6455 HTTP upgrade handshakes: allowed origin and a fixed synthetic disallowed origin. A fresh nonce and expected handshake response are checked; every connection closes immediately. No frames, authentication, browser credentials or proxy forwarding are supported.

The `scripts/security/loopback_fixture_proxy.py` developer harness requires a dedicated loopback target, separate loopback listener port (0 selects one), a maximum of 1–8 incoming connections, a 1–30 second listener window and synthetic confirmation. It requires a reviewed digest before binding. Only the exact fixture GET/HEAD is forwarded; CONNECT, credentials, other methods, external targets and redirects are blocked. Only bounded response content and non-secret result metadata are emitted. This is not a general-purpose intercepting proxy or TLS MITM.

The `scripts/security/oauth_pkce_fixtures.py` harness uses only three dedicated synthetic routes on the same literal loopback origin (authorization, token and registered callback). It plans up to five requests for a valid authorization-code/S256 PKCE baseline, a fixed unregistered redirect URI, and an independently issued code with a wrong verifier. The callback and any other redirect are never followed; codes, verifiers and tokens are kept transient and never included in the report. It does not initiate real login or verify OIDC ID tokens.

The `scripts/security/wstg_coverage.py` CLI lists the 96 versioned top-level WSTG v4.2 test identifiers from the official 11-family index. Optional local fixture JSON reports are shape- and status-consistency-checked and attached to related test IDs; malformed, partial, missing and review outcomes remain distinct. All production verdicts remain not established. This tracks partial mechanisms and operator-supplied receipts, not compliance or independently verified WSTG coverage.

## Repository fixture acceptance evidence

Run `python3 scripts/security/fixture_acceptance.py --output fixture-acceptance.json` in the repository. The fixed allowlist executes API validation, multipart upload policy, WebSocket origin, OAuth/PKCE, single-destination observer and coverage-ledger tests. The CI step checks the expected SHA against the actual checkout and persists a result artifact with test identifiers and outcomes, including missing required controls. No arbitrary target or credentials can be supplied. A skip, error, missing test or expected failure is not counted as a pass. These are repository regression/loopback results, not independent per-test WSTG execution or real-world precision/recall. The operator-receipt ledger additionally rejects contradictory HTTP statuses, missing prerequisite controls, and inconsistent request counts.

## Merge gate

A feature is not complete merely because it compiles or appears in the desktop. Require exact-candidate CI, a native loopback or synthetic staging acceptance test with positive and negative controls for each family, approval and scope negative tests, response extraction/redaction tests, partial coverage outcomes, rollback or clean-up for mutations, and documented residual limitations. Do not waive failed checks or report a universal 10/10 score.
