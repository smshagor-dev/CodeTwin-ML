//! Native host collectors for Windows and Linux with an explicit capability
//! model. Every collector reports what it could and could not observe;
//! nothing escalates privileges or hides itself. External programs are only
//! the operating system's own read-only tools, invoked with fixed arguments
//! and a timeout.
use std::collections::HashMap;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use rusqlite::params;
use serde::Serialize;
use serde_json::{json, Value};

use crate::schema::{RawEvent, Severity, SourceKind};
use crate::store::Soc;
use crate::util::{now_ms, sha256_hex, truncate};
use crate::{Result, SocError};

const MAX_OUTPUT: usize = 8 * 1024 * 1024;
const MAX_INVENTORY_EVENTS: usize = 500;

#[derive(Debug, Clone, Serialize)]
pub struct HostIdentity {
    pub hostname: String,
    pub os: String,
    pub os_version: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Capability {
    pub id: &'static str,
    pub name: &'static str,
    /// Implemented for this operating system.
    pub supported: bool,
    pub requires_privilege: bool,
    /// Usable by the current process right now.
    pub available: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct InventoryItem {
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub location: String,
    pub detail: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct PostureResult {
    pub check_id: &'static str,
    pub status: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    pub evidence: String,
    pub cwe: Option<&'static str>,
}

/// Run an OS tool with fixed arguments, no stdin, no window and a timeout.
pub fn run_bounded(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> Result<(i32, String, String)> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn()?;
    let drain = |mut r: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut kept = Vec::new();
            let mut buf = [0u8; 16 * 1024];
            while let Ok(n) = r.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if kept.len() < MAX_OUTPUT {
                    kept.extend_from_slice(&buf[..n.min(MAX_OUTPUT - kept.len())]);
                }
            }
            String::from_utf8_lossy(&kept).into_owned()
        })
    };
    let out = drain(Box::new(child.stdout.take().expect("piped stdout")));
    let err = drain(Box::new(child.stderr.take().expect("piped stderr")));
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(SocError::Invalid(format!(
                "{program} timed out after {}s",
                timeout.as_secs()
            )));
        }
        std::thread::sleep(Duration::from_millis(40));
    };
    Ok((
        status.code().unwrap_or(-1),
        out.join().unwrap_or_default(),
        err.join().unwrap_or_default(),
    ))
}

#[cfg(windows)]
fn powershell(script: &str, timeout_secs: u64) -> Result<String> {
    let (code, out, err) = run_bounded(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", script],
        Duration::from_secs(timeout_secs),
    )?;
    if code != 0 {
        return Err(SocError::Invalid(format!(
            "PowerShell exited {code}: {}",
            truncate(err.trim(), 300)
        )));
    }
    Ok(out)
}

/// PowerShell's ConvertTo-Json emits a bare object for one item.
#[cfg(windows)]
fn json_items(text: &str) -> Vec<Value> {
    match serde_json::from_str::<Value>(text.trim()) {
        Ok(Value::Array(items)) => items,
        Ok(v @ Value::Object(_)) => vec![v],
        _ => Vec::new(),
    }
}

#[cfg(windows)]
fn s(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

pub fn host_identity() -> HostIdentity {
    let hostname = std::env::var("COMPUTERNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "localhost".into());
    HostIdentity {
        hostname,
        os: std::env::consts::OS.into(),
        os_version: os_version(),
    }
}

fn os_version() -> String {
    #[cfg(windows)]
    {
        run_bounded("cmd.exe", &["/C", "ver"], Duration::from_secs(5))
            .map(|(_, o, _)| o.trim().to_string())
            .unwrap_or_default()
    }
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|t| {
                t.lines().find_map(|l| {
                    l.strip_prefix("PRETTY_NAME=")
                        .map(|v| v.trim_matches('"').to_string())
                })
            })
            .unwrap_or_default()
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        String::new()
    }
}

/// Whether this process runs with administrator/root rights. Never
/// attempts to acquire them.
pub fn is_privileged() -> bool {
    #[cfg(windows)]
    {
        // High mandatory level SID is present only in an elevated token.
        run_bounded("whoami.exe", &["/groups"], Duration::from_secs(10))
            .map(|(_, out, _)| out.contains("S-1-16-12288") || out.contains("S-1-16-16384"))
            .unwrap_or(false)
    }
    #[cfg(unix)]
    {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("Uid:"))
                    .and_then(|l| l.split_whitespace().nth(2).map(|euid| euid == "0"))
            })
            .unwrap_or(false)
    }
    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}

pub fn capabilities(privileged: bool) -> Vec<Capability> {
    let windows = cfg!(windows);
    let linux = cfg!(target_os = "linux");
    let both = windows || linux;
    let auth_detail = if windows {
        if privileged {
            "Windows Security log logon events 4624/4625 via wevtutil".to_string()
        } else {
            "Reading the Security log requires an elevated agent or Event Log Readers membership"
                .to_string()
        }
    } else if linux {
        let readable = ["/var/log/auth.log", "/var/log/secure"]
            .iter()
            .any(|p| std::fs::File::open(p).is_ok());
        if readable {
            "sshd/PAM logon lines from /var/log/auth.log or /var/log/secure".to_string()
        } else {
            "auth log is not readable by this user (root or adm group required); journald is not read".to_string()
        }
    } else {
        "not implemented on this platform".to_string()
    };
    let auth_available = if windows {
        privileged
    } else {
        linux
            && ["/var/log/auth.log", "/var/log/secure"]
                .iter()
                .any(|p| std::fs::File::open(p).is_ok())
    };
    vec![
        Capability { id: "fim", name: "File integrity monitoring", supported: true, requires_privilege: false, available: true,
            detail: "Real-time OS change notifications (while monitoring runs) plus periodic hash/metadata reconciliation of explicitly monitored paths".into() },
        Capability { id: "processes", name: "Process inventory", supported: both, requires_privilege: false, available: both,
            detail: if windows { "Win32_Process via CIM; other users' command lines need elevation".into() }
                    else if linux { "/proc; other users' command lines may be hidden".into() }
                    else { "not implemented on this platform".into() } },
        Capability { id: "services", name: "Service inventory", supported: both, requires_privilege: false, available: both,
            detail: if windows { "Win32_Service via CIM".into() } else { "systemd unit files".into() } },
        Capability { id: "startup", name: "Startup/persistence locations", supported: both, requires_privilege: false, available: both,
            detail: if windows { "HKLM/HKCU Run and RunOnce keys and Startup folders".into() }
                    else { "cron, XDG autostart, rc.local; root crontabs need root".into() } },
        Capability { id: "packages", name: "Software inventory", supported: both, requires_privilege: false, available: both,
            detail: if windows { "Uninstall registry keys (machine and current user)".into() } else { "dpkg status or rpm database".into() } },
        Capability { id: "auth", name: "Authentication events", supported: both, requires_privilege: true, available: auth_available, detail: auth_detail },
        Capability { id: "posture", name: "Security configuration assessment", supported: both, requires_privilege: false, available: both,
            detail: "Firewall, remote access, account and exposed-listener checks; some checks report unknown without privilege".into() },
        Capability { id: "network_listeners", name: "Exposed listener detection", supported: both, requires_privilege: false, available: both,
            detail: if windows { "netstat -ano".into() } else { "/proc/net/tcp and tcp6".into() } },
        Capability { id: "kernel_telemetry", name: "Kernel process/network telemetry (ETW/eBPF)", supported: false, requires_privilege: true, available: false,
            detail: "Not implemented: process creation between inventory passes is not observed".into() },
        Capability { id: "remote_collection", name: "Remote endpoint enrollment", supported: false, requires_privilege: false, available: false,
            detail: "Not implemented: this build only monitors the local enrolled machine; no network listener is opened".into() },
    ]
}

// ------------------------------------------------------------- inventory

pub fn collect_processes() -> Result<Vec<InventoryItem>> {
    #[cfg(windows)]
    {
        let out = powershell(
            "Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine | ConvertTo-Json -Compress -Depth 2",
            60,
        )?;
        Ok(json_items(&out)
            .iter()
            .map(|p| InventoryItem {
                name: s(p, "Name"),
                version: String::new(),
                publisher: String::new(),
                location: s(p, "ProcessId"),
                detail: json!({
                    "pid": p.get("ProcessId"), "ppid": p.get("ParentProcessId"),
                    "executable": s(p, "ExecutablePath"),
                    "command_line": truncate(&s(p, "CommandLine"), 2000),
                }),
            })
            .filter(|i| !i.name.is_empty())
            .collect())
    }
    #[cfg(target_os = "linux")]
    {
        let mut items = Vec::new();
        for entry in std::fs::read_dir("/proc")?.flatten() {
            let pid = entry.file_name().to_string_lossy().to_string();
            if !pid.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            let base = entry.path();
            let Ok(name) = std::fs::read_to_string(base.join("comm")) else {
                continue;
            };
            let cmdline = std::fs::read(base.join("cmdline"))
                .map(|b| {
                    String::from_utf8_lossy(&b)
                        .replace('\0', " ")
                        .trim()
                        .to_string()
                })
                .unwrap_or_default();
            let status = std::fs::read_to_string(base.join("status")).unwrap_or_default();
            let field = |k: &str| {
                status
                    .lines()
                    .find(|l| l.starts_with(k))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_string()
            };
            let exe = std::fs::read_link(base.join("exe"))
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            items.push(InventoryItem {
                name: name.trim().to_string(),
                version: String::new(),
                publisher: String::new(),
                location: pid.clone(),
                detail: json!({"pid": pid.parse::<i64>().ok(), "ppid": field("PPid:").parse::<i64>().ok(), "uid": field("Uid:"),
                               "executable": exe, "command_line": truncate(&cmdline, 2000)}),
            });
        }
        Ok(items)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Err(SocError::Unsupported("process inventory".into()))
    }
}

pub fn collect_services() -> Result<Vec<InventoryItem>> {
    #[cfg(windows)]
    {
        let out = powershell(
            "Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,PathName,StartName | ConvertTo-Json -Compress -Depth 2",
            60,
        )?;
        Ok(json_items(&out)
            .iter()
            .map(|v| InventoryItem {
                name: s(v, "Name"),
                version: String::new(),
                publisher: String::new(),
                location: String::new(),
                detail: json!({"display_name": s(v, "DisplayName"), "state": s(v, "State"), "start_mode": s(v, "StartMode"),
                               "path": truncate(&s(v, "PathName"), 1000), "account": s(v, "StartName")}),
            })
            .filter(|i| !i.name.is_empty())
            .collect())
    }
    #[cfg(target_os = "linux")]
    {
        let mut items = Vec::new();
        for dir in [
            "/etc/systemd/system",
            "/lib/systemd/system",
            "/usr/lib/systemd/system",
        ] {
            let Ok(rd) = std::fs::read_dir(dir) else {
                continue;
            };
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if !name.ends_with(".service") {
                    continue;
                }
                let path = e.path();
                let content = std::fs::read(&path).unwrap_or_default();
                let exec = String::from_utf8_lossy(&content)
                    .lines()
                    .find_map(|l| {
                        l.trim()
                            .strip_prefix("ExecStart=")
                            .map(|s| truncate(s, 1000))
                    })
                    .unwrap_or_default();
                items.push(InventoryItem {
                    name,
                    version: String::new(),
                    publisher: String::new(),
                    location: path.to_string_lossy().to_string(),
                    detail: json!({"sha256": sha256_hex(&content), "exec_start": exec}),
                });
            }
        }
        Ok(items)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Err(SocError::Unsupported("service inventory".into()))
    }
}

pub fn collect_startup() -> Result<Vec<InventoryItem>> {
    #[cfg(windows)]
    {
        let script = r#"
$keys = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
$out = @()
foreach ($k in $keys) { if (Test-Path $k) { $p = Get-ItemProperty -Path $k
  foreach ($n in $p.PSObject.Properties) { if ($n.Name -notlike 'PS*') { $out += [pscustomobject]@{Location=$k; Name=$n.Name; Value=[string]$n.Value} } } } }
$folders = [Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup')
foreach ($f in $folders) { if ($f -and (Test-Path $f)) { Get-ChildItem -LiteralPath $f -File | ForEach-Object {
  $out += [pscustomobject]@{Location=$f; Name=$_.Name; Value=(Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash} } } }
$out | ConvertTo-Json -Compress -Depth 2
"#;
        let out = powershell(script, 60)?;
        Ok(json_items(&out)
            .iter()
            .map(|v| InventoryItem {
                name: s(v, "Name"),
                version: String::new(),
                publisher: String::new(),
                location: s(v, "Location"),
                detail: json!({"value": truncate(&s(v, "Value"), 1000)}),
            })
            .filter(|i| !i.name.is_empty())
            .collect())
    }
    #[cfg(target_os = "linux")]
    {
        let mut items = Vec::new();
        let mut add_file = |path: std::path::PathBuf, location: &str| {
            if let Ok(content) = std::fs::read(&path) {
                items.push(InventoryItem {
                    name: path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
                    version: String::new(),
                    publisher: String::new(),
                    location: location.to_string(),
                    detail: json!({"path": path.to_string_lossy(), "sha256": sha256_hex(&content), "bytes": content.len()}),
                });
            }
        };
        add_file("/etc/crontab".into(), "/etc");
        add_file("/etc/rc.local".into(), "/etc");
        let mut dirs: Vec<String> = [
            "/etc/cron.d",
            "/etc/cron.hourly",
            "/etc/cron.daily",
            "/etc/xdg/autostart",
            "/var/spool/cron/crontabs",
            "/var/spool/cron",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        if let Ok(home) = std::env::var("HOME") {
            dirs.push(format!("{home}/.config/autostart"));
        }
        for dir in dirs {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for e in rd.flatten() {
                if e.file_type().is_ok_and(|t| t.is_file()) {
                    add_file(e.path(), &dir);
                }
            }
        }
        Ok(items)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Err(SocError::Unsupported("startup locations".into()))
    }
}

pub fn collect_packages() -> Result<Vec<InventoryItem>> {
    #[cfg(windows)]
    {
        let script = r#"
$paths = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
Get-ItemProperty -Path $paths -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } |
  Select-Object DisplayName,DisplayVersion,Publisher,InstallLocation | ConvertTo-Json -Compress -Depth 2
"#;
        let out = powershell(script, 60)?;
        Ok(json_items(&out)
            .iter()
            .map(|v| InventoryItem {
                name: s(v, "DisplayName"),
                version: s(v, "DisplayVersion"),
                publisher: s(v, "Publisher"),
                location: String::new(),
                detail: json!({"ecosystem": "windows", "install_location": s(v, "InstallLocation")}),
            })
            .filter(|i| !i.name.is_empty())
            .collect())
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = std::fs::read_to_string("/var/lib/dpkg/status") {
            return Ok(parse_dpkg_status(&status));
        }
        let (code, out, err) = run_bounded(
            "rpm",
            &["-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n"],
            Duration::from_secs(60),
        )
        .map_err(|_| SocError::Unsupported("no dpkg status file and rpm is unavailable".into()))?;
        if code != 0 {
            return Err(SocError::Invalid(format!(
                "rpm failed: {}",
                truncate(&err, 200)
            )));
        }
        Ok(out
            .lines()
            .filter_map(|l| {
                let mut p = l.split('\t');
                let name = p.next()?.to_string();
                Some(InventoryItem {
                    name,
                    version: p.next().unwrap_or("").into(),
                    publisher: p.next().unwrap_or("").into(),
                    location: String::new(),
                    detail: json!({"ecosystem": "rpm"}),
                })
            })
            .collect())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Err(SocError::Unsupported("software inventory".into()))
    }
}

pub fn parse_dpkg_status(text: &str) -> Vec<InventoryItem> {
    text.split("\n\n")
        .filter_map(|block| {
            let get = |k: &str| block.lines().find_map(|l| l.strip_prefix(k).map(|v| v.trim().to_string()));
            let status = get("Status:").unwrap_or_default();
            if !status.ends_with("installed") || status.contains("not-installed") {
                return None;
            }
            let name = get("Package:")?;
            let version = get("Version:").unwrap_or_default();
            // Distribution advisories are keyed by source package; "Source:"
            // is omitted when it equals the binary name and carries its own
            // version in parentheses when that differs.
            let (source, source_version) = match get("Source:") {
                Some(s) => match s.split_once(" (") {
                    Some((n, v)) => (n.trim().to_string(), v.trim_end_matches(')').trim().to_string()),
                    None => (s, version.clone()),
                },
                None => (name.clone(), version.clone()),
            };
            Some(InventoryItem {
                name,
                version,
                publisher: get("Maintainer:").unwrap_or_default(),
                location: String::new(),
                detail: json!({"ecosystem": "dpkg", "architecture": get("Architecture:").unwrap_or_default(),
                    "source": source, "source_version": source_version}),
            })
        })
        .collect()
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct InventorySync {
    pub kind: String,
    pub items: usize,
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
    pub first_snapshot: bool,
    pub events: usize,
}

fn fingerprint(item: &InventoryItem, kind: &str) -> String {
    let relevant = match kind {
        "process" => json!([
            item.detail.get("executable"),
            item.detail.get("command_line")
        ]),
        "service" => json!([
            item.detail.get("path"),
            item.detail.get("start_mode"),
            item.detail.get("account"),
            item.detail.get("sha256"),
            item.detail.get("exec_start")
        ]),
        "startup" => json!([item.detail.get("value"), item.detail.get("sha256")]),
        _ => json!([item.version]),
    };
    sha256_hex(format!("{}|{relevant}", item.version).as_bytes())
}

/// Replace the inventory snapshot for `kind` and turn differences into
/// events. The first snapshot of startup/service/package inventories is a
/// baseline and produces no change events; process sightings are always
/// reported so execution rules see command lines.
pub fn sync_inventory(
    soc: &Soc,
    asset_id: &str,
    kind: &str,
    items: Vec<InventoryItem>,
) -> Result<(InventorySync, Vec<RawEvent>)> {
    if !["package", "process", "service", "startup"].contains(&kind) {
        return Err(SocError::Invalid(format!("unknown inventory kind {kind}")));
    }
    let now = now_ms();
    let mut existing: HashMap<(String, String), String> = HashMap::new();
    {
        let mut stmt = soc.conn.prepare("SELECT name, location, fingerprint FROM soc_inventory WHERE asset_id = ?1 AND kind = ?2")?;
        let rows = stmt.query_map(params![asset_id, kind], |r| {
            Ok(((r.get(0)?, r.get(1)?), r.get(2)?))
        })?;
        for row in rows {
            let (k, v) = row?;
            existing.insert(k, v);
        }
    }
    let first = existing.is_empty();
    let mut sync = InventorySync {
        kind: kind.into(),
        items: items.len(),
        first_snapshot: first,
        ..Default::default()
    };
    let mut events = Vec::new();
    let tx = soc.conn.unchecked_transaction()?;
    let mut seen = std::collections::HashSet::new();
    for item in &items {
        let key = (item.name.clone(), item.location.clone());
        if !seen.insert(key.clone()) {
            continue;
        }
        let fp = fingerprint(item, kind);
        let change = match existing.get(&key) {
            None => Some("added"),
            Some(old) if *old != fp => Some("changed"),
            _ => None,
        };
        tx.execute(
            "INSERT INTO soc_inventory (asset_id, kind, name, version, publisher, location, detail_json, fingerprint, first_seen_ms, observed_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?9)
             ON CONFLICT(asset_id, kind, name, location) DO UPDATE SET version = excluded.version, publisher = excluded.publisher,
               detail_json = excluded.detail_json, fingerprint = excluded.fingerprint, observed_ms = excluded.observed_ms",
            params![asset_id, kind, item.name, item.version, item.publisher, item.location, item.detail.to_string(), fp, now],
        )?;
        match change {
            Some("added") => sync.added += 1,
            Some(_) => sync.changed += 1,
            None => {}
        }
        let emit = change.is_some() && (kind == "process" || !first);
        if emit && events.len() < MAX_INVENTORY_EVENTS {
            events.push(inventory_event(
                asset_id,
                kind,
                change.unwrap_or("added"),
                item,
                now,
            ));
        }
    }
    for (name, location) in existing.keys() {
        if seen.contains(&(name.clone(), location.clone())) {
            continue;
        }
        tx.execute(
            "DELETE FROM soc_inventory WHERE asset_id = ?1 AND kind = ?2 AND name = ?3 AND location = ?4",
            params![asset_id, kind, name, location],
        )?;
        sync.removed += 1;
        if kind != "process" && events.len() < MAX_INVENTORY_EVENTS {
            let item = InventoryItem {
                name: name.clone(),
                version: String::new(),
                publisher: String::new(),
                location: location.clone(),
                detail: json!({}),
            };
            events.push(inventory_event(asset_id, kind, "removed", &item, now));
        }
    }
    tx.commit()?;
    sync.events = events.len();
    Ok((sync, events))
}

fn inventory_event(
    asset_id: &str,
    kind: &str,
    change: &str,
    item: &InventoryItem,
    now: i64,
) -> RawEvent {
    let (category, action, severity) = match (kind, change) {
        ("process", _) => ("process", "observed", Severity::Info),
        ("service", "added") => ("service", "created", Severity::Low),
        ("service", "changed") => ("service", "modified", Severity::Low),
        ("service", _) => ("service", "removed", Severity::Info),
        ("startup", "added") => ("startup", "added", Severity::Medium),
        ("startup", "changed") => ("startup", "modified", Severity::Medium),
        ("startup", _) => ("startup", "removed", Severity::Info),
        (_, "added") => ("package", "installed", Severity::Info),
        (_, "changed") => ("package", "updated", Severity::Info),
        _ => ("package", "removed", Severity::Info),
    };
    let summary = match kind {
        "process" => format!("Process observed: {} (pid {})", item.name, item.location),
        _ => format!("{} {}: {}", kind, action, item.name),
    };
    let mut ev = RawEvent::new(
        asset_id,
        SourceKind::Host,
        kind,
        category,
        action,
        now,
        summary,
    )
    .severity(severity)
    .field("name", item.name.clone());
    if kind == "process" {
        ev = ev
            .field("process_name", item.name.clone())
            .field("pid", item.location.clone());
    } else {
        ev = ev.field("location", item.location.clone());
    }
    if !item.version.is_empty() {
        ev = ev.field("version", item.version.clone());
    }
    if let Value::Object(map) = &item.detail {
        for (k, v) in map {
            if !v.is_null() && v != "" {
                ev.fields.insert(k.clone(), v.clone());
            }
        }
    }
    ev
}

pub fn inventory(
    soc: &Soc,
    asset_id: &str,
    kind: &str,
    query: Option<&str>,
    limit: i64,
) -> Result<Vec<Value>> {
    let like = format!("%{}%", query.unwrap_or("").replace('%', ""));
    let mut stmt = soc.conn.prepare(
        "SELECT name, version, publisher, location, detail_json, first_seen_ms, observed_ms FROM soc_inventory
         WHERE asset_id = ?1 AND kind = ?2 AND (name LIKE ?3 OR location LIKE ?3) ORDER BY name LIMIT ?4",
    )?;
    let rows = stmt.query_map(params![asset_id, kind, like, limit.clamp(1, 5000)], |r| {
        let detail: String = r.get(4)?;
        Ok(json!({
            "name": r.get::<_, String>(0)?, "version": r.get::<_, String>(1)?, "publisher": r.get::<_, String>(2)?,
            "location": r.get::<_, String>(3)?, "detail": serde_json::from_str::<Value>(&detail).unwrap_or(Value::Null),
            "first_seen_ms": r.get::<_, i64>(5)?, "observed_ms": r.get::<_, i64>(6)?,
        }))
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

// ------------------------------------------------------------ auth events

/// Collect logon successes/failures since `cursor`. Returns the events and
/// the new cursor.
pub fn collect_auth_events(
    asset_id: &str,
    cursor: Option<&str>,
) -> Result<(Vec<RawEvent>, Option<String>)> {
    #[cfg(windows)]
    {
        let last: u64 = cursor.and_then(|c| c.parse().ok()).unwrap_or(0);
        let query = if last > 0 {
            format!("*[System[(EventID=4624 or EventID=4625) and EventRecordID>{last}]]")
        } else {
            "*[System[(EventID=4624 or EventID=4625)]]".to_string()
        };
        let q = format!("/q:{query}");
        let (code, out, err) = run_bounded(
            "wevtutil.exe",
            &["qe", "Security", &q, "/f:xml", "/c:500", "/rd:true"],
            Duration::from_secs(60),
        )?;
        if code != 0 {
            let reason = if err.to_lowercase().contains("access") {
                "reading the Security event log requires an elevated agent or Event Log Readers membership".to_string()
            } else {
                format!("wevtutil exited {code}: {}", truncate(err.trim(), 200))
            };
            return Err(SocError::Unsupported(reason));
        }
        let (events, max_id) = parse_windows_logons(asset_id, &out);
        let next = max_id.max(last);
        Ok((events, Some(next.to_string())))
    }
    #[cfg(target_os = "linux")]
    {
        let path = ["/var/log/auth.log", "/var/log/secure"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists())
            .ok_or_else(|| {
                SocError::Unsupported(
                    "no /var/log/auth.log or /var/log/secure (journald-only hosts are not read)"
                        .into(),
                )
            })?;
        use std::io::{Seek, SeekFrom};
        let mut file = std::fs::File::open(path).map_err(|e| {
            SocError::Unsupported(format!(
                "{path} is not readable: {e} (root or adm group required)"
            ))
        })?;
        let len = file.metadata()?.len();
        let (prev_path, prev_off) = cursor
            .and_then(|c| c.rsplit_once(':'))
            .map(|(p, o)| (p.to_string(), o.parse::<u64>().unwrap_or(0)))
            .unwrap_or_default();
        // First run starts near the end; rotation (shrink) restarts at 0.
        let start = if prev_path != path {
            len.saturating_sub(256 * 1024)
        } else if prev_off > len {
            0
        } else {
            prev_off
        };
        file.seek(SeekFrom::Start(start))?;
        let mut buf = Vec::new();
        file.take(2 * 1024 * 1024).read_to_end(&mut buf)?;
        // Only consume complete lines.
        let consumed = buf
            .iter()
            .rposition(|&b| b == b'\n')
            .map(|i| i + 1)
            .unwrap_or(0);
        let text = String::from_utf8_lossy(&buf[..consumed]);
        let events = parse_auth_log(asset_id, &text, now_ms());
        Ok((events, Some(format!("{path}:{}", start + consumed as u64))))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (asset_id, cursor);
        Err(SocError::Unsupported("authentication events".into()))
    }
}

fn auth_event(
    asset_id: &str,
    action: &str,
    ms: i64,
    user: &str,
    ip: &str,
    raw_id: &str,
    extra: &[(&str, Value)],
) -> RawEvent {
    let what = if action == "login_failed" {
        "Failed logon"
    } else {
        "Successful logon"
    };
    let mut ev = RawEvent::new(
        asset_id,
        SourceKind::System,
        "auth",
        "auth",
        action,
        ms,
        format!("{what} for {user} from {ip}"),
    )
    .severity(if action == "login_failed" {
        Severity::Low
    } else {
        Severity::Info
    })
    .field("user", user.to_lowercase())
    .field("source_ip", ip)
    .dedup(raw_id.to_string());
    for (k, v) in extra {
        ev.fields.insert((*k).into(), v.clone());
    }
    ev
}

pub fn parse_windows_logons(asset_id: &str, xml: &str) -> (Vec<RawEvent>, u64) {
    use regex::Regex;
    use std::sync::OnceLock;
    static RE: OnceLock<(Regex, Regex, Regex, Regex)> = OnceLock::new();
    let (id_re, rec_re, time_re, data_re) = RE.get_or_init(|| {
        (
            Regex::new(r"<EventID[^>]*>(\d+)</EventID>").unwrap(),
            Regex::new(r"<EventRecordID>(\d+)</EventRecordID>").unwrap(),
            Regex::new(r"<TimeCreated SystemTime=['\x22]([^'\x22]+)['\x22]").unwrap(),
            Regex::new(r"<Data Name=['\x22](\w+)['\x22]>([^<]*)</Data>").unwrap(),
        )
    });
    let mut events = Vec::new();
    let mut max_id = 0;
    for chunk in xml.split("</Event>") {
        let (Some(id), Some(rec), Some(time)) = (
            id_re.captures(chunk),
            rec_re.captures(chunk),
            time_re.captures(chunk),
        ) else {
            continue;
        };
        let rec: u64 = rec[1].parse().unwrap_or(0);
        max_id = max_id.max(rec);
        let data: HashMap<String, String> = data_re
            .captures_iter(chunk)
            .map(|c| (c[1].to_string(), c[2].to_string()))
            .collect();
        let user = data.get("TargetUserName").cloned().unwrap_or_default();
        let logon_type = data.get("LogonType").cloned().unwrap_or_default();
        // Machine accounts and service/system logons are noise for this rule set.
        if user.ends_with('$') || user.is_empty() || matches!(logon_type.as_str(), "0" | "4" | "5")
        {
            continue;
        }
        let Ok(ms) = chrono::DateTime::parse_from_rfc3339(&time[1]).map(|t| t.timestamp_millis())
        else {
            continue;
        };
        let action = if &id[1] == "4625" {
            "login_failed"
        } else {
            "login_success"
        };
        let ip = data.get("IpAddress").cloned().unwrap_or_else(|| "-".into());
        events.push(auth_event(
            asset_id,
            action,
            ms,
            &user,
            &ip,
            &format!("winlog:{rec}"),
            &[
                ("event_id", Value::from(id[1].to_string())),
                ("logon_type", Value::from(logon_type)),
                (
                    "domain",
                    Value::from(data.get("TargetDomainName").cloned().unwrap_or_default()),
                ),
                (
                    "workstation",
                    Value::from(data.get("WorkstationName").cloned().unwrap_or_default()),
                ),
            ],
        ));
    }
    events.reverse();
    (events, max_id)
}

pub fn parse_auth_log(asset_id: &str, text: &str, now: i64) -> Vec<RawEvent> {
    use regex::Regex;
    use std::sync::OnceLock;
    static RE: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (failed, accepted) = RE.get_or_init(|| {
        (
            Regex::new(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)")
                .unwrap(),
            Regex::new(
                r"Accepted (?:password|publickey|keyboard-interactive/pam) for (\S+) from (\S+)",
            )
            .unwrap(),
        )
    });
    let year = chrono::DateTime::from_timestamp_millis(now)
        .map(|d| d.format("%Y").to_string())
        .unwrap_or_else(|| "2026".into());
    let mut out = Vec::new();
    for line in text.lines() {
        let (action, caps) = if let Some(c) = failed.captures(line) {
            ("login_failed", c)
        } else if let Some(c) = accepted.captures(line) {
            ("login_success", c)
        } else {
            continue;
        };
        // RFC 3339 prefix (rsyslog high-precision) or classic "Mon dd HH:MM:SS".
        let first = line.split_whitespace().next().unwrap_or("");
        let ms = chrono::DateTime::parse_from_rfc3339(first)
            .map(|t| t.timestamp_millis())
            .ok()
            .or_else(|| {
                let stamp: String = line.chars().take(15).collect();
                chrono::NaiveDateTime::parse_from_str(
                    &format!("{year} {stamp}"),
                    "%Y %b %e %H:%M:%S",
                )
                .ok()
                .map(|t| t.and_utc().timestamp_millis())
                .map(|ms| {
                    if ms > now + 86_400_000 {
                        ms - 365 * 86_400_000
                    } else {
                        ms
                    }
                })
            });
        let Some(ms) = ms else { continue };
        let raw_id = format!("authlog:{}", sha256_hex(line.as_bytes()));
        out.push(auth_event(
            asset_id,
            action,
            ms,
            &caps[1],
            &caps[2],
            &raw_id,
            &[("timestamp_basis", Value::from("syslog"))],
        ));
    }
    out
}

// ----------------------------------------------------------------- posture

const RISKY_PORTS: &[(u16, &str, Severity)] = &[
    (21, "FTP", Severity::Medium),
    (23, "Telnet", Severity::High),
    (2375, "Docker API (unauthenticated)", Severity::Critical),
    (5900, "VNC", Severity::Medium),
    (6379, "Redis", Severity::High),
    (9200, "Elasticsearch", Severity::High),
    (11211, "Memcached", Severity::High),
    (27017, "MongoDB", Severity::High),
];

/// Listening TCP ports bound to all interfaces.
pub fn listening_all_interfaces() -> Result<Vec<u16>> {
    #[cfg(windows)]
    {
        let (_, out, _) = run_bounded(
            "netstat.exe",
            &["-ano", "-p", "TCP"],
            Duration::from_secs(30),
        )?;
        let (_, out6, _) = run_bounded(
            "netstat.exe",
            &["-ano", "-p", "TCPv6"],
            Duration::from_secs(30),
        )
        .unwrap_or_default();
        let mut ports = Vec::new();
        for line in out.lines().chain(out6.lines()) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 4 && cols[3] == "LISTENING" {
                let local = cols[1];
                if local.starts_with("0.0.0.0:") || local.starts_with("[::]:") {
                    if let Some(p) = local.rsplit(':').next().and_then(|p| p.parse().ok()) {
                        ports.push(p);
                    }
                }
            }
        }
        ports.sort();
        ports.dedup();
        Ok(ports)
    }
    #[cfg(target_os = "linux")]
    {
        let mut ports = Vec::new();
        for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
            let Ok(text) = std::fs::read_to_string(file) else {
                continue;
            };
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 4 || cols[3] != "0A" {
                    continue;
                }
                let Some((addr, port)) = cols[1].split_once(':') else {
                    continue;
                };
                if addr.chars().all(|c| c == '0') {
                    if let Ok(p) = u16::from_str_radix(port, 16) {
                        ports.push(p);
                    }
                }
            }
        }
        ports.sort();
        ports.dedup();
        Ok(ports)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Err(SocError::Unsupported("listener detection".into()))
    }
}

pub fn posture_checks(privileged: bool) -> Vec<PostureResult> {
    let mut out = Vec::new();
    match listening_all_interfaces() {
        Ok(ports) => {
            let risky: Vec<String> = RISKY_PORTS
                .iter()
                .filter(|(p, _, _)| ports.contains(p))
                .map(|(p, n, _)| format!("{n} on port {p}"))
                .collect();
            let sev = RISKY_PORTS
                .iter()
                .filter(|(p, _, _)| ports.contains(p))
                .map(|(_, _, s)| *s)
                .max()
                .unwrap_or(Severity::Info);
            out.push(PostureResult {
                check_id: "net.exposed_risky_listeners",
                status: if risky.is_empty() { "pass" } else { "fail" },
                severity: if risky.is_empty() { Severity::Info } else { sev },
                title: "Risky services listening on all interfaces",
                evidence: if risky.is_empty() {
                    format!("{} TCP ports listen on all interfaces; none is a known risky plaintext/unauthenticated service", ports.len())
                } else {
                    format!("Listening on all interfaces: {}", risky.join(", "))
                },
                cwe: Some("CWE-306"),
            });
        }
        Err(e) => out.push(PostureResult {
            check_id: "net.exposed_risky_listeners",
            status: "unknown",
            severity: Severity::Info,
            title: "Risky services listening on all interfaces",
            evidence: e.to_string(),
            cwe: None,
        }),
    }
    #[cfg(windows)]
    windows_posture(&mut out, privileged);
    #[cfg(target_os = "linux")]
    linux_posture(&mut out, privileged);
    #[cfg(not(any(windows, target_os = "linux")))]
    let _ = privileged;
    out
}

#[cfg(windows)]
fn reg_dword(key: &str, value: &str) -> Option<u32> {
    let (code, out, _) = run_bounded(
        "reg.exe",
        &["query", key, "/v", value],
        Duration::from_secs(10),
    )
    .ok()?;
    if code != 0 {
        return None;
    }
    out.lines()
        .find(|l| l.contains("REG_DWORD"))
        .and_then(|l| l.split_whitespace().last())
        .and_then(|v| u32::from_str_radix(v.trim_start_matches("0x"), 16).ok())
}

#[cfg(windows)]
fn windows_posture(out: &mut Vec<PostureResult>, _privileged: bool) {
    match run_bounded(
        "netsh.exe",
        &["advfirewall", "show", "allprofiles", "state"],
        Duration::from_secs(20),
    ) {
        Ok((0, text, _)) => {
            let states: Vec<&str> = text
                .lines()
                .filter_map(|l| {
                    let t = l.trim();
                    t.strip_prefix("State").map(|v| v.trim())
                })
                .collect();
            let (status, evidence) = if states.is_empty() {
                (
                    "unknown",
                    "netsh output did not contain profile states (localized output is not parsed)"
                        .to_string(),
                )
            } else if states.iter().any(|s| s.eq_ignore_ascii_case("OFF")) {
                (
                    "fail",
                    format!("Firewall profile states: {}", states.join(", ")),
                )
            } else {
                (
                    "pass",
                    format!("Firewall profile states: {}", states.join(", ")),
                )
            };
            out.push(PostureResult {
                check_id: "win.firewall.enabled",
                status,
                severity: Severity::High,
                title: "Windows Firewall enabled on all profiles",
                evidence,
                cwe: Some("CWE-284"),
            });
        }
        other => out.push(PostureResult {
            check_id: "win.firewall.enabled",
            status: "unknown",
            severity: Severity::High,
            title: "Windows Firewall enabled on all profiles",
            evidence: format!(
                "netsh failed: {}",
                match other {
                    Ok((c, _, e)) => format!("exit {c} {}", truncate(&e, 120)),
                    Err(e) => e.to_string(),
                }
            ),
            cwe: None,
        }),
    }
    let uac = reg_dword(
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "EnableLUA",
    );
    out.push(PostureResult {
        check_id: "win.uac.enabled",
        status: match uac {
            Some(0) => "fail",
            Some(_) => "pass",
            None => "unknown",
        },
        severity: Severity::High,
        title: "User Account Control enabled",
        evidence: format!(
            "EnableLUA = {}",
            uac.map(|v| v.to_string())
                .unwrap_or_else(|| "not readable".into())
        ),
        cwe: Some("CWE-250"),
    });
    let rdp = reg_dword(
        r"HKLM\System\CurrentControlSet\Control\Terminal Server",
        "fDenyTSConnections",
    );
    let nla = reg_dword(
        r"HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
        "UserAuthentication",
    );
    out.push(PostureResult {
        check_id: "win.rdp.nla",
        status: match (rdp, nla) {
            (Some(1), _) => "pass",
            (Some(0), Some(0)) => "fail",
            (Some(0), Some(_)) => "pass",
            _ => "unknown",
        },
        severity: Severity::High,
        title: "Remote Desktop disabled or requires Network Level Authentication",
        evidence: {
            let show =
                |v: Option<u32>| v.map_or_else(|| "not readable".to_string(), |v| v.to_string());
            format!(
                "fDenyTSConnections = {}, UserAuthentication = {}",
                show(rdp),
                show(nla)
            )
        },
        cwe: Some("CWE-287"),
    });
    let smb1 = reg_dword(
        r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "SMB1",
    );
    out.push(PostureResult {
        check_id: "win.smb1.server",
        status: match smb1 {
            Some(0) => "pass",
            Some(_) => "fail",
            None => "unknown",
        },
        severity: Severity::High,
        title: "SMBv1 server disabled",
        evidence: format!(
            "LanmanServer SMB1 = {}",
            smb1.map(|v| v.to_string())
                .unwrap_or_else(|| "not set (OS default applies; not asserted)".into())
        ),
        cwe: Some("CWE-327"),
    });
    match powershell("(Get-MpComputerStatus).RealTimeProtectionEnabled", 30) {
        Ok(v) => {
            let v = v.trim().to_string();
            out.push(PostureResult {
                check_id: "win.defender.realtime",
                status: match v.as_str() {
                    "True" => "pass",
                    "False" => "fail",
                    _ => "unknown",
                },
                severity: Severity::High,
                title: "Microsoft Defender real-time protection on",
                evidence: format!("RealTimeProtectionEnabled = {v}"),
                cwe: None,
            });
        }
        Err(e) => out.push(PostureResult {
            check_id: "win.defender.realtime",
            status: "unknown",
            severity: Severity::High,
            title: "Microsoft Defender real-time protection on",
            evidence: format!(
                "Defender status unavailable (another AV may be active): {}",
                truncate(&e.to_string(), 160)
            ),
            cwe: None,
        }),
    }
}

#[cfg(target_os = "linux")]
fn linux_posture(out: &mut Vec<PostureResult>, privileged: bool) {
    let mut sshd = String::new();
    let have_sshd = std::fs::read_to_string("/etc/ssh/sshd_config")
        .map(|t| sshd.push_str(&t))
        .is_ok();
    if let Ok(rd) = std::fs::read_dir("/etc/ssh/sshd_config.d") {
        for e in rd.flatten() {
            if let Ok(t) = std::fs::read_to_string(e.path()) {
                sshd.push('\n');
                sshd.push_str(&t);
            }
        }
    }
    // sshd uses the first occurrence of a keyword.
    let directive = |key: &str| {
        sshd.lines().find_map(|l| {
            let mut p = l.split_whitespace();
            (p.next()?.eq_ignore_ascii_case(key))
                .then(|| p.next().unwrap_or("").to_ascii_lowercase())
        })
    };
    if have_sshd {
        let root = directive("PermitRootLogin");
        out.push(PostureResult {
            check_id: "linux.ssh.permit_root_login",
            status: if root.as_deref() == Some("yes") {
                "fail"
            } else {
                "pass"
            },
            severity: Severity::High,
            title: "SSH root password logon disabled",
            evidence: format!(
                "PermitRootLogin = {}",
                root.unwrap_or_else(|| "not set (default prohibit-password)".into())
            ),
            cwe: Some("CWE-250"),
        });
        let pw = directive("PasswordAuthentication");
        out.push(PostureResult {
            check_id: "linux.ssh.password_auth",
            status: if pw.as_deref() == Some("no") {
                "pass"
            } else {
                "fail"
            },
            severity: Severity::Medium,
            title: "SSH password authentication disabled",
            evidence: format!(
                "PasswordAuthentication = {}",
                pw.unwrap_or_else(|| "not set (default yes)".into())
            ),
            cwe: Some("CWE-307"),
        });
    } else {
        out.push(PostureResult {
            check_id: "linux.ssh.permit_root_login",
            status: "unsupported",
            severity: Severity::Info,
            title: "SSH root password logon disabled",
            evidence: "/etc/ssh/sshd_config not present".into(),
            cwe: None,
        });
    }
    {
        use std::os::unix::fs::PermissionsExt;
        let shadow = std::fs::metadata("/etc/shadow").map(|m| m.permissions().mode() & 0o777);
        out.push(PostureResult {
            check_id: "linux.shadow.permissions",
            status: match shadow {
                Ok(m) if m & 0o004 != 0 => "fail",
                Ok(_) => "pass",
                Err(_) => "unknown",
            },
            severity: Severity::Critical,
            title: "/etc/shadow not world-readable",
            evidence: match shadow {
                Ok(m) => format!("mode {m:o}"),
                Err(e) => e.to_string(),
            },
            cwe: Some("CWE-732"),
        });
    }
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let uid0: Vec<&str> = passwd
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.len() > 2 && f[2] == "0" && f[0] != "root").then_some(f[0])
        })
        .collect();
    out.push(PostureResult {
        check_id: "linux.accounts.extra_uid0",
        status: if passwd.is_empty() {
            "unknown"
        } else if uid0.is_empty() {
            "pass"
        } else {
            "fail"
        },
        severity: Severity::High,
        title: "No accounts other than root with UID 0",
        evidence: if uid0.is_empty() {
            "only root has UID 0".into()
        } else {
            format!("UID 0 accounts: {}", uid0.join(", "))
        },
        cwe: Some("CWE-250"),
    });
    let fw = if privileged {
        match run_bounded("nft", &["list", "ruleset"], Duration::from_secs(15)) {
            Ok((0, text, _)) if text.contains("chain") => {
                ("pass", "nftables ruleset is loaded".to_string())
            }
            Ok((0, _, _)) => ("fail", "nftables ruleset is empty".to_string()),
            _ => (
                "unknown",
                "nft is unavailable; iptables is not inspected".to_string(),
            ),
        }
    } else {
        (
            "unknown",
            "inspecting the firewall ruleset requires root".to_string(),
        )
    };
    out.push(PostureResult {
        check_id: "linux.firewall.ruleset",
        status: fw.0,
        severity: Severity::Medium,
        title: "Host firewall ruleset loaded",
        evidence: fw.1,
        cwe: Some("CWE-284"),
    });
}

/// Persist posture results; a check that regresses from pass to fail
/// produces a `config/posture_regressed` event.
pub fn record_posture(
    soc: &Soc,
    asset_id: &str,
    results: &[PostureResult],
) -> Result<Vec<RawEvent>> {
    let now = now_ms();
    let mut events = Vec::new();
    let tx = soc.conn.unchecked_transaction()?;
    for r in results {
        let previous: Option<String> = tx
            .query_row(
                "SELECT status FROM soc_posture_findings WHERE asset_id = ?1 AND check_id = ?2",
                params![asset_id, r.check_id],
                |row| row.get(0),
            )
            .ok();
        tx.execute(
            "INSERT INTO soc_posture_findings (asset_id, check_id, status, severity, title, evidence, cwe, observed_ms)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)
             ON CONFLICT(asset_id, check_id) DO UPDATE SET status = excluded.status, severity = excluded.severity,
               title = excluded.title, evidence = excluded.evidence, cwe = excluded.cwe, observed_ms = excluded.observed_ms",
            params![asset_id, r.check_id, r.status, r.severity.as_str(), r.title, truncate(&r.evidence, 2000), r.cwe, now],
        )?;
        if r.status == "fail" && previous.as_deref() == Some("pass") {
            events.push(
                RawEvent::new(
                    asset_id,
                    SourceKind::Host,
                    "posture",
                    "config",
                    "posture_regressed",
                    now,
                    format!("Security setting regressed: {}", r.title),
                )
                .severity(r.severity)
                .field("check_id", r.check_id)
                .field("evidence", truncate(&r.evidence, 500)),
            );
        }
    }
    tx.commit()?;
    Ok(events)
}

pub fn posture(soc: &Soc, asset_id: &str) -> Result<Vec<Value>> {
    let mut stmt = soc.conn.prepare(
        "SELECT check_id, status, severity, title, evidence, cwe, observed_ms FROM soc_posture_findings
         WHERE asset_id = ?1 ORDER BY CASE status WHEN 'fail' THEN 0 WHEN 'unknown' THEN 1 ELSE 2 END, check_id",
    )?;
    let rows = stmt.query_map([asset_id], |r| {
        Ok(json!({
            "check_id": r.get::<_, String>(0)?, "status": r.get::<_, String>(1)?, "severity": r.get::<_, String>(2)?,
            "title": r.get::<_, String>(3)?, "evidence": r.get::<_, String>(4)?, "cwe": r.get::<_, Option<String>>(5)?,
            "observed_ms": r.get::<_, i64>(6)?,
        }))
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_auth_lines() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-11-02T12:00:00Z")
            .unwrap()
            .timestamp_millis();
        let text = "Nov  2 09:40:01 web sshd[123]: Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2\n\
                    2026-11-02T09:41:00.000000+00:00 web sshd[124]: Accepted publickey for alice from 198.51.100.4 port 2222 ssh2\n\
                    Nov  2 09:42:00 web CRON[1]: unrelated";
        let ev = parse_auth_log("h", text, now);
        assert_eq!(ev.len(), 2);
        assert_eq!(ev[0].action, "login_failed");
        assert_eq!(ev[0].fields["user"], "admin");
        assert_eq!(ev[1].action, "login_success");
        assert_eq!(ev[1].fields["source_ip"], "198.51.100.4");
    }

    #[test]
    fn parses_windows_logon_xml() {
        let xml = "<Event><System><EventID>4625</EventID><TimeCreated SystemTime='2026-11-02T09:00:00.0000000Z'/>\
                   <EventRecordID>77</EventRecordID></System><EventData><Data Name='TargetUserName'>Bob</Data>\
                   <Data Name='LogonType'>3</Data><Data Name='IpAddress'>10.0.0.5</Data></EventData></Event>\
                   <Event><System><EventID>4624</EventID><TimeCreated SystemTime='2026-11-02T09:00:01.0000000Z'/>\
                   <EventRecordID>78</EventRecordID></System><EventData><Data Name='TargetUserName'>HOST$</Data>\
                   <Data Name='LogonType'>3</Data></EventData></Event>";
        let (ev, max) = parse_windows_logons("h", xml);
        assert_eq!(max, 78);
        assert_eq!(ev.len(), 1, "machine account skipped");
        assert_eq!(ev[0].fields["user"], "bob");
    }

    #[test]
    fn parses_dpkg_status() {
        let text = "Package: openssl\nStatus: install ok installed\nVersion: 3.0.2-0ubuntu1.10\n\n\
                    Package: gone\nStatus: deinstall ok config-files\nVersion: 1\n\n\
                    Package: libssl3\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.2-0ubuntu1.10\n\n\
                    Package: libc-bin\nStatus: install ok installed\nSource: glibc (2.39-0ubuntu8)\nVersion: 2.39-0ubuntu8.1\n";
        let items = parse_dpkg_status(text);
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].version, "3.0.2-0ubuntu1.10");
        assert_eq!(items[0].detail["source"], "openssl");
        assert_eq!(items[1].detail["source"], "openssl");
        assert_eq!(items[2].detail["source"], "glibc");
        assert_eq!(items[2].detail["source_version"], "2.39-0ubuntu8");
    }

    #[test]
    fn capability_model_marks_unimplemented_sources() {
        let caps = capabilities(false);
        let kernel = caps.iter().find(|c| c.id == "kernel_telemetry").unwrap();
        assert!(!kernel.supported && !kernel.available);
        assert!(caps.iter().any(|c| c.id == "fim" && c.available));
    }
}
