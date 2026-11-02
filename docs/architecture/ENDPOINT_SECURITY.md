# Native Endpoint Security (P1)

CodeTwin's own local-first endpoint security layer: host telemetry, a
normalized event pipeline, declarative detection, incident correlation, file
integrity monitoring, posture and offline vulnerability correlation, an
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
| File integrity (hash + metadata scan of configured paths) | yes | yes | none |
| Processes (with command line) | CIM `Win32_Process` | `/proc` | other users' command lines need elevation |
| Services | CIM `Win32_Service` | systemd unit files | none |
| Startup/persistence | Run/RunOnce keys, Startup folders | cron, rc.local, XDG autostart | root crontabs need root |
| Software inventory | Uninstall registry keys | dpkg status / rpm | none |
| Logon success/failure | Security log 4624/4625 | `/var/log/auth.log` or `/var/log/secure` | Event Log Readers/admin; root or `adm` |
| Posture | firewall profiles, UAC, RDP NLA, SMBv1, Defender real-time | sshd root/password login, `/etc/shadow` mode, extra UID 0, nftables | some checks report `unknown` without privilege |
| Exposed risky listeners | `netstat` | `/proc/net/tcp*` | none |
| Kernel telemetry (ETW/eBPF) | not implemented | not implemented | — |

Capabilities are reported per process and shown in the UI. "unknown" never
counts as a pass. FIM is periodic scanning (no kernel watcher); whole drives
are refused, symlinks are recorded but not followed, and limits are 20,000
files per path and 64 MiB per hashed file.

## Monitoring

`soc_monitor_state` holds one row per collector (interval, last run/success,
error, consecutive failures with exponential backoff up to 6 h, cursor).
Tasks are claimed atomically, so the agent and the desktop never run the same
collector concurrently; stale claims are released after 30 minutes.

* `codetwin-agent enroll` — explicit local enrollment.
* `codetwin-agent run [--mode service]` — heartbeats every tick; a graceful
  `codetwin-agent stop` (stop file) marks it stopped, a lost heartbeat marks it
  crashed after 3 minutes.
* `codetwin-agent service-unit` prints a systemd unit or a Windows scheduled
  task for an administrator to install. The agent never elevates itself. A
  native Windows SCM service is not implemented.
* The desktop can run the scheduler while the window is open; it registers as
  a `desktop` agent and is never shown as background monitoring.

## Analyst

`analyst::investigate` builds a report in which every statement cites ids
from an evidence index (incident, alerts, rules, events, posture checks,
vulnerability observations, succeeded responses). The library also accepts
an `AnalystModel` for hypotheses: the case file is fenced as untrusted data,
the model gets no tools, and hypotheses citing unknown ids, mentioning
unknown ids, or asserting remediation without a succeeded response are
rejected and listed. The desktop build has no model client, so it produces
the deterministic report only. Security evidence is never sent off the machine.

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

Advisory feeds are imported explicitly from a local JSON file
(`{"source", "advisories": [{"id","ecosystem","package","package_match"?,
"affected":[{"introduced","fixed"|"last_affected"}],"cve","cwe","severity",
"summary"}]}`) and matched offline with a dpkg-style version comparator.
Observations carry advisory source and import time; risk score combines
severity, asset criticality and failing posture checks. Packages in
ecosystems without advisories are reported as not assessed. Online advisory
download is not implemented.

## Notifications

Deduplicated per incident and severity (high and critical incidents and
escalations). Delivered in-app and as window toasts with per-channel delivery
history and up to three attempts. OS notifications, email and webhooks are
not implemented.

## Not implemented (P1 remainder)

Remote multi-endpoint enrollment and authenticated transport (no listener is
opened), kernel-level telemetry, real-time file watchers, Windows SCM service,
online advisory updates, OS/email/webhook notifications, macOS collectors,
model-backed analyst hypotheses in the desktop app.

## Dependencies

`chrono` (MIT OR Apache-2.0) for RFC 3339 parsing; everything else was
already a workspace dependency.

## Tests

`cargo test -p endpoint-security` runs unit tests plus
`tests/scenarios.rs` (event detection, FIM, correlation, restart
persistence, evidence-bound investigation, response approval, vulnerability
correlation, monitor, retention) and `tests/dashboard_contract.rs`, which
regenerates or verifies `apps/desktop/src/workspace/security/__fixtures__/soc-dashboard.json`
(`SOC_FIXTURE_WRITE=1`). `socViews.test.tsx` renders that fixture.
