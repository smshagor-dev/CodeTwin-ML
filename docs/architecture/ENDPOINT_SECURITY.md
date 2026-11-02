# Native Endpoint Security (P1)

CodeTwin's own local-first endpoint security layer: host telemetry, a
normalized event pipeline, declarative detection, incident correlation, real-time
and periodic file integrity monitoring, posture and offline vulnerability correlation, an
evidence-bound analyst and human-approved response. It shares the CodeTwin
SQLite database (migration `0047_endpoint_security`) and does not depend on,
embed or copy any external SIEM/XDR. Wazuh, Falco, osquery, Sigma and
Velociraptor were used only as architectural references; no rules or code
were taken from them.

## Components

| Path | Role |
| --- | --- |
| `crates/endpoint-security` | Library: schema, ingestion, rules, detection, FIM, collectors, posture, vulnerabilities, analyst, response, monitor |
| `crates/endpoint-agent` | `codetwin-agent` binary that runs the scheduler without the desktop window |
| `apps/desktop/src-tauri/src/soc_commands.rs` | Tauri commands (`soc_*`) |
| `apps/desktop/src/workspace/security/Soc*.tsx`, `socApi.ts` | Security → *Endpoint Security Operations* workspace |

## Data flow

```
collectors / FIM / import ──► RawEvent ──► normalize (validate, timestamp, redact, dedup key)
        │                                        │
        └── agent (unprivileged or elevated)     ▼
                                  SQLite transaction: soc_events
                                         │  rules (match / threshold / sequence, IOC)
                                         ▼
                                soc_rule_matches ─► soc_alerts (dedup, suppression)
                                                        │ same asset within window
                                                        ▼
                                                 soc_incidents (+ append-only history,
                                                 escalation, notifications)
```

* **Event schema v1**: `asset_id`, `source{kind, collector, host}`,
  `category`, `action`, `severity`, `timestamp` (epoch s/ms or RFC 3339),
  `summary`, `fields`, optional `dedup_key`. Unknown fields are rejected,
  field maps are limited to 64 keys / 32 KiB, timestamps more than 24 h in the
  future are rejected (5 min–24 h is clamped and recorded as
  `clock_skew_ms`). Credential-named keys and secret-shaped values (AWS keys,
  bearer tokens, private keys, JWTs, `password=` arguments) are redacted
  before storage. Events for unenrolled assets are rejected. Batches over
  1,000 events are dropped and counted per collector.
* **Rules** are JSON data, versioned (every version kept in
  `soc_rule_versions`), strictly validated (field paths, operator set, regex
  size, nesting ≤ 8, ≤ 64 conditions) and cannot run commands. Kinds: match,
  match + threshold (count in window, per group), ordered sequence. The `ct.`
  prefix is reserved for built-ins; custom rules can be tested against
  fixtures without persisting anything.
* **Alerts** carry deterministic evidence: matched conditions with observed
  values, rule version and definition hash, and the contributing event ids.
  Repeat matches for the same rule and group within `suppress_secs` update
  the existing alert. Analysts can acknowledge or mark false positive, which
  can add an expiring suppression.
* **Incidents** group alerts on the same asset inside the correlation window
  (default 1 h). Severity only rises: to the highest alert, plus one level
  when three distinct rules correlate. Timelines, root-cause *candidates*
  (earliest event, most repeated account/process/file/address) and lifecycle
  history (append-only) are derived from stored records.

## Built-in detections

`ct.fim.monitored_file_changed` (T1565.001), `ct.persistence.startup_entry_added`
(T1547.001, T1053.003), `ct.service.created` (T1543.003/.002),
`ct.auth.repeated_failures` (T1110, 5 in 5 min), `ct.auth.failures_then_success`
(T1110 + T1078, sequence in 10 min), `ct.ioc.known_bad_hash` (T1204.002),
`ct.ioc.known_bad_process`, `ct.process.encoded_powershell` (T1059.001),
`ct.posture.regressed` (T1562), `ct.agent.collector_failure`.

## Collection and capability model

| Source | Windows | Linux | Privilege |
| --- | --- | --- | --- |
| File integrity: real-time change feed + periodic reconciliation scan of configured paths | ReadDirectoryChangesW | inotify | none |
| Processes (with command line) | CIM `Win32_Process` | `/proc` | other users' command lines need elevation |
| Services | CIM `Win32_Service` | systemd unit files | none |
| Startup/persistence | Run/RunOnce keys, Startup folders | cron, rc.local, XDG autostart | root crontabs need root |
| Software inventory | Uninstall registry keys | dpkg status (with source package) / rpm | none |
| Logon success/failure | Security log 4624/4625 | `/var/log/auth.log` or `/var/log/secure` | Event Log Readers/admin; root or `adm` |
| Posture | firewall profiles, UAC, RDP NLA, SMBv1, Defender real-time | sshd root/password login, `/etc/shadow` mode, extra UID 0, nftables | some checks report `unknown` without privilege |
| Exposed risky listeners | `netstat` | `/proc/net/tcp*` | none |
| Kernel telemetry (ETW/eBPF) | not implemented | not implemented | — |

Capabilities are reported per process and shown in the UI. "unknown" never
counts as a pass. Whole drives are refused, symlinks are recorded but not
followed, and limits are 20,000 files per path and 64 MiB per hashed file.

### Real-time file integrity

While the agent or desktop monitoring runs, `realtime::RealtimeFim` watches
every enabled path that has a baseline. Notifications only say which paths
changed: each debounced batch is de-duplicated (a changed folder covers
changes inside it) and every target is re-checked against its slice of the
baseline, so repeated or no-op writes produce no events. Events are tagged
`observed_by: realtime` and advance only that baseline slice, so the periodic
scan never reports them twice. The notification queue is bounded (4,096);
an overflow, an OS rescan request, a watcher error or more than 256 changed
paths in one batch triggers a full reconciliation scan instead. Start-up
reconciles every watched path, so changes made while nothing was watching
are still reported. Exclusions and file limits apply (`limit_reached` is an
event). Paths that cannot be watched are listed and stay covered by the
periodic `fim` task, which remains the fallback for everything.

## Monitoring

`soc_monitor_state` holds one row per collector (interval, last run/success,
error, consecutive failures with exponential backoff up to 6 h, cursor).
Tasks are claimed atomically, so the agent and the desktop never run the same
collector concurrently; stale claims are released after 30 minutes.

* `codetwin-agent enroll` — explicit local enrollment.
* `codetwin-agent run [--mode service] [--no-realtime]` — heartbeats every
  tick and processes real-time FIM between ticks; a graceful
  `codetwin-agent stop` (stop file) marks it stopped, a lost heartbeat marks it
  crashed after 3 minutes.
* Windows: `codetwin-agent service install|uninstall|start|stop|restart|status`
  manages a native service (`CodeTwinEndpointAgent`, LocalSystem, automatic
  start, restart after 30 s on failure) through the Service Control Manager.
  `install` only prints its plan until `--confirm` is given and refuses to run
  without an elevated prompt; the agent never elevates itself. The service
  uses its own database under `%ProgramData%\CodeTwin\endpoint` and is
  enrolled at install time. `status` works without elevation.
* Linux: `codetwin-agent service-unit` prints a hardened systemd unit for an
  administrator to install.
* The desktop can run the scheduler (with real-time FIM) while the window is
  open; it registers as a `desktop` agent and is never shown as background
  monitoring. The installed service's state is queried separately (SCM or
  `systemctl show`) and shown on its own line.

## Analyst

`analyst::investigate` builds a report in which every statement cites ids
from an evidence index (incident, alerts, rules, events, posture checks,
vulnerability observations, succeeded responses). Optionally a model adds
hypotheses through `AnalystModel`: the desktop uses CodeTwin's existing
OpenAI-compatible client (`CODETWIN_MODEL_ENDPOINT`, `CODETWIN_MODEL_ID`)
and only when that endpoint is on loopback — security evidence is never sent
to a remote model. The case file is redacted and fenced as untrusted data,
the model gets no tools, and hypotheses citing unknown ids, mentioning
unknown ids, or asserting remediation without a succeeded response are
rejected and listed. Without a local model the deterministic report is
produced unchanged.

## Response

Allowlist: `quarantine_file` (regular file inside an enabled monitored path,
≤ 256 MiB), `fim_rebaseline`, `suppress_detection`, `add_ioc`. Each is
proposed with a dry-run preview, approved against the preview's SHA-256
(re-validated at approval), re-checked before execution, verified afterwards
and reversible by rollback. Executions interrupted by a crash are marked
failed for manual verification. Every step and every refusal is written to
the append-only `soc_response_audit`. There are no process-kill, account,
network-blocking or command actions.

## Vulnerabilities

Two advisory sources, both matched locally with a dpkg-style version
comparator:

* Local JSON files imported explicitly
  (`{"source", "advisories": [{"id","ecosystem","package","package_match"?,
  "affected":[{"introduced","fixed"|"last_affected"}],"cve","cwe","severity",
  "summary"}]}`).
* OSV.dev for Debian and Ubuntu packages (`feeds.rs`). Because this sends
  installed source-package names and versions to a third party, it is off
  until `osv_online_updates` is set to `true`. Only
  `https://api.osv.dev` is accepted (certificate-verified, no redirects,
  bounded responses, id checks); results are cached in `soc_advisories` and
  `soc_feed_state` records endpoint, last success, last error, counts and a
  SHA-256 digest of the fetched content. The cache is refreshed when older
  than `osv_max_age_hours` (default 24); when a refresh fails, cached
  advisories keep working and the failure and cache age are shown. Severity
  comes from the source label or CVSS v3 vector; when neither exists the
  advisory is marked "severity not rated by the source".

Distribution advisories name source packages, so dpkg inventory records each
binary package's source name and version and matches either. Observations
carry the matched name, version and basis, advisory source and import time;
risk score combines severity, asset criticality and failing posture checks.
Packages in ecosystems without advisories (including Windows software) are
reported as not assessed, never as clean.

## Notifications

Every new incident and every escalation creates one deduplicated
notification. Delivery channels (`soc_notification_channels`) route by their
own minimum severity:

* Webhook — HTTPS only (plain HTTP only to loopback), no redirects, JSON
  payload, optional HMAC-SHA256 signature in `X-CodeTwin-Signature` over
  `timestamp.body` with `X-CodeTwin-Timestamp`.
* Email — SMTP via `lettre` with TLS or STARTTLS (unencrypted only to a
  relay on this machine), optional authentication.
* OS — native notifications (`tauri-plugin-notification`) shown by the
  desktop app while it runs.
* In-app — the notification list and window toasts (desktop minimum
  severity setting).

Each channel gets at most three attempts per notification (backoff 1 min,
then 5 min); every attempt is recorded in `soc_notification_deliveries`.
Channels are only sent notifications from the last 24 hours. Webhook URLs,
signing keys and SMTP passwords are stored in the OS credential store
(Windows Credential Manager, Linux Secret Service via `keyring`, failing
closed when none is available) or read from a `CODETWIN_SOC_*` environment
variable for headless services; the database holds only the reference.
Delivery errors are reported by category and never include URLs or
credentials. A service running as LocalSystem cannot read a user's
Credential Manager entries; use environment-variable secrets for it.

## Multi-machine collection (`fleet.rs`)

A collector is started explicitly with `codetwin-agent fleet serve --bind
HOST:PORT` (binding beyond loopback needs `--allow-network`); nothing listens
otherwise. Transport is TLS 1.3 only (rustls). The collector's self-signed
certificate (rcgen) is pinned by SHA-256 fingerprint inside the enrollment
token, so no CA or trust-store change is involved.

* Enrollment: `fleet token --addr HOST:PORT` (or the desktop's Remote
  endpoints section) creates a single-use token valid 1 minute to 7 days;
  only the secret's SHA-256 is stored. `fleet join TOKEN` on the remote
  machine generates its own Ed25519 key (ring), enrolls it as a `remote`
  asset and saves its credentials owner-only next to its database.
* Every later request is signed over canonical JSON and carries a strictly
  increasing sequence number and a timestamp within ±5 minutes; replays,
  tampering and stale requests are refused and audited.
* `run` forwards the machine's own new local events after each scheduler
  tick (cursor-based, ≤ 500 events per batch, original event ids as dedup
  keys so resends after a lost acknowledgement are duplicates). Events are
  only accepted for the device's own asset. Each pass starts with a signed
  heartbeat.
* `fleet revoke DEVICE_ID` (or the desktop) refuses the device's next
  request and retires its asset; `fleet rotate-key` replaces a device key
  with a request signed by the current key. Frames ≤ 4 MiB, ≤ 32 concurrent
  connections, 30 s I/O timeouts.
* Token creation, enrollment (and refusals), signature and replay
  rejections, key rotation and revocation are written to the append-only
  `soc_fleet_audit`.

Limits: the collector's private key is a file next to its database
(owner-only on Unix, folder ACL on Windows); certificate rotation requires
re-enrolling devices; there is no remote command channel to agents.

## Not implemented (subsequent releases)

Kernel-level telemetry (ETW/eBPF), macOS collectors, OSV coverage
for distributions other than Debian/Ubuntu and for Windows software, OS
notifications from the background service itself (they are shown by the
desktop app).

## Dependencies

| Crate | License | Used for |
| --- | --- | --- |
| `chrono` | MIT OR Apache-2.0 | RFC 3339 parsing |
| `notify` 8 (+ `inotify`, `notify-types`) | CC0-1.0, ISC, MIT OR Apache-2.0 | real-time file change feed |
| `lettre` 0.11 | MIT | SMTP delivery (rustls) |
| `keyring` 3 (+ `secret-service`, `zbus`) | MIT OR Apache-2.0, MIT | OS credential store |
| `windows-service` 0.8 | MIT OR Apache-2.0 | Windows SCM registration and control |
| `tauri-plugin-notification` 2 | Apache-2.0 OR MIT | native OS notifications |
| `rustls` 0.23, `ring` 0.17 | Apache-2.0 OR ISC OR MIT, Apache-2.0 AND ISC | collector TLS 1.3 and device Ed25519 signatures |
| `rcgen` 0.14 | MIT OR Apache-2.0 | collector certificate generation |

All are compatible with CodeTwin-ML's Apache-2.0 license.

## Tests

`cargo test -p endpoint-security` runs unit tests plus:

* `tests/scenarios.rs` — event detection, FIM, correlation, restart
  persistence, evidence-bound investigation, response approval,
  vulnerability correlation, monitor, retention.
* `tests/realtime_fim.rs` — real OS change feed: change → event → alert →
  incident, no-op writes, exclusions, nested create/delete, no double
  reporting with the periodic scan, burst fallback, file limit, restart
  reconciliation.
* `tests/notifications.rs` — real HTTP and SMTP delivery to loopback
  servers: routing, retry/backoff, give-up after three attempts, HMAC
  signature, secrets kept out of SQLite and error text, environment
  secrets, test sends; on Windows, a Credential Manager round trip.
* `tests/advisory_feed.rs` — OSV client against a local OSV-compatible
  server: source-package matching, local version check, offline fallback,
  refused unofficial endpoints, opt-in gating.
* `tests/analyst_model.rs` — analyst through the real model client against a
  loopback chat-completions server: evidence-backed hypotheses kept,
  fabricated ones rejected, redaction, no tools, remote endpoints refused.
* `tests/fleet.rs` — real TLS on loopback: single-use, expiring tokens,
  certificate pinning, forwarding with detection on the collector, cursor
  and dedup, per-device asset scoping, batch limit, replay/tamper/key
  rotation/revocation refusals, append-only audit, plain TCP refused.
* `tests/dashboard_contract.rs` — regenerates or verifies
  `apps/desktop/src/workspace/security/__fixtures__/soc-dashboard.json`
  (`SOC_FIXTURE_WRITE=1`), which `socViews.test.tsx` and
  `scripts/security/verify-soc-workspace.cjs` (Chromium, all ten views,
  fixture IPC — not native Tauri) render.
* `scripts/security/verify-soc-desktop.cjs` — native desktop validation on
  Windows: launches the real `codetwin-desktop.exe` against an isolated
  `CODETWIN_DATA_DIR`, attaches to its WebView2 over CDP and drives
  enrollment, FIM baseline, desktop monitoring with real-time watching, a
  real file change through to an incident, incident lifecycle, webhook test
  and incident delivery to a loopback receiver, an approved and executed
  response, and an investigation, all against the real Rust backend.
