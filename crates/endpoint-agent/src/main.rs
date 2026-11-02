//! `codetwin-agent` — runs CodeTwin's endpoint monitoring scheduler as a
//! standalone process or as a native Windows service / systemd unit that an
//! administrator installed, independent of the desktop window.
//!
//! The agent never elevates itself, never hides, opens no network listener
//! and only monitors the local machine after explicit enrollment.
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use codetwin_core::Database;
use endpoint_security::collectors::{capabilities, host_identity, is_privileged};
use endpoint_security::monitor::{self, MonitorContext};
use endpoint_security::realtime::{self, RealtimeFim};
use endpoint_security::util::now_ms;
use endpoint_security::{fleet, response, Soc};
use serde_json::json;

#[cfg(windows)]
mod winsvc;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const APP_IDENTIFIER: &str = "dev.smshagor.codetwinml";
const STOP_FILE: &str = "codetwin-agent.stop";

const USAGE: &str = "codetwin-agent <command> [--db PATH]

Commands:
  enroll [--actor NAME]      Explicitly enroll this machine for monitoring
  run [--once] [--mode standalone|service] [--tick-secs N] [--no-realtime]
                             Run the monitoring scheduler until stopped
  stop                       Ask a running agent to shut down gracefully
  status                     Print agents, monitor tasks and open findings
  capabilities               Print what can be collected with current rights
  fim-add PATH [--exclude PATTERN]...
                             Explicitly add a folder or file to integrity monitoring
  fim-list                   List monitored paths
  service install [--confirm] | uninstall | start | stop | restart | status
                             Windows: manage the native service (administrator
                             prompt required except for status; install only
                             prints its plan until --confirm is given)
  service-unit               Print a systemd unit (Linux) to install yourself

Multi-machine collection (TLS 1.3, pinned certificate, signed requests):
  fleet token --addr HOST:PORT [--label NAME] [--ttl-mins N]
                             Create a single-use enrollment token (shown once)
  fleet serve --bind ADDR [--allow-network]
                             Run the collector; binding beyond loopback needs
                             --allow-network
  fleet devices | fleet revoke DEVICE_ID | fleet audit
  fleet join TOKEN           Enroll this machine with a collector
  fleet push                 Forward new local events now (run does this too)
  fleet rotate-key           Replace this device's signing key

--db defaults to the CodeTwin desktop database in the user's app data folder
(for `service`, %ProgramData%\\CodeTwin\\endpoint\\codetwin.sqlite3).";

fn default_db() -> Option<PathBuf> {
    let base = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Application Support"))
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
    }?;
    Some(base.join(APP_IDENTIFIER).join("codetwin.sqlite3"))
}

#[derive(Clone)]
struct Args {
    command: String,
    db: PathBuf,
    db_given: bool,
    once: bool,
    mode: String,
    tick_secs: u64,
    actor: String,
    realtime: bool,
    confirm: bool,
    bind: Option<String>,
    addr: Option<String>,
    label: String,
    ttl_mins: i64,
    allow_network: bool,
    positional: Vec<String>,
    exclusions: Vec<String>,
}

fn parse_args() -> Result<Args, String> {
    let mut it = std::env::args().skip(1);
    let command = it.next().ok_or(USAGE)?;
    let mut args = Args {
        command,
        db: default_db().ok_or("cannot determine the default database path; pass --db")?,
        db_given: false,
        once: false,
        mode: "standalone".into(),
        tick_secs: 15,
        actor: std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "local-admin".into()),
        realtime: true,
        confirm: false,
        bind: None,
        addr: None,
        label: "endpoint".into(),
        ttl_mins: 60,
        allow_network: false,
        positional: Vec::new(),
        exclusions: Vec::new(),
    };
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--db" => {
                args.db = PathBuf::from(it.next().ok_or("--db needs a path")?);
                args.db_given = true;
            }
            "--once" => args.once = true,
            "--no-realtime" => args.realtime = false,
            "--confirm" => args.confirm = true,
            "--allow-network" => args.allow_network = true,
            "--bind" => args.bind = Some(it.next().ok_or("--bind needs host:port")?),
            "--addr" => args.addr = Some(it.next().ok_or("--addr needs host:port")?),
            "--label" => args.label = it.next().ok_or("--label needs a value")?,
            "--ttl-mins" => {
                args.ttl_mins = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .ok_or("--ttl-mins needs a number")?
            }
            "--mode" => {
                args.mode = it.next().ok_or("--mode needs a value")?;
                if !["standalone", "service"].contains(&args.mode.as_str()) {
                    return Err("--mode must be standalone or service".into());
                }
            }
            "--tick-secs" => {
                args.tick_secs = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .filter(|v| (1..=3600).contains(v))
                    .ok_or("--tick-secs must be 1-3600")?
            }
            "--actor" => args.actor = it.next().ok_or("--actor needs a value")?,
            "--exclude" => args
                .exclusions
                .push(it.next().ok_or("--exclude needs a pattern")?),
            "-h" | "--help" => return Err(USAGE.into()),
            other if !other.starts_with("--") => args.positional.push(other.to_string()),
            other => return Err(format!("unknown argument {other}\n\n{USAGE}")),
        }
    }
    Ok(args)
}

fn log(kind: &str, detail: serde_json::Value) {
    println!(
        "{}",
        json!({"ms": now_ms(), "kind": kind, "detail": detail})
    );
}

fn local_asset(soc: &Soc) -> Result<String, String> {
    let identity = host_identity();
    soc.assets()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|a| a.revoked_ms.is_none() && a.hostname.eq_ignore_ascii_case(&identity.hostname))
        .map(|a| a.id)
        .ok_or_else(|| {
            format!(
                "{} is not enrolled; run `codetwin-agent enroll` first",
                identity.hostname
            )
        })
}

fn open(db: &Path) -> Result<Database, String> {
    if let Some(dir) = db.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let database = Database::open(db).map_err(|e| e.to_string())?;
    Soc::new(database.connection())
        .bootstrap()
        .map_err(|e| e.to_string())?;
    Ok(database)
}

/// Run the scheduler and real-time FIM until `should_stop` (a service
/// manager stop) or the stop file appears; with `--once`, one pass only.
fn run(args: &Args, should_stop: &dyn Fn() -> bool) -> Result<(), String> {
    let database = open(&args.db)?;
    let soc = Soc::new(database.connection());
    let recovered_tasks = monitor::recover_interrupted(soc.conn).map_err(|e| e.to_string())?;
    let stale_agents = soc.recover_stale_agents().map_err(|e| e.to_string())?;
    let interrupted_responses =
        response::recover_interrupted(soc.conn).map_err(|e| e.to_string())?;
    let asset_id = local_asset(&soc)?;
    if let Some(other) = soc
        .agents()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|a| a.alive && a.asset_id == asset_id && a.mode != "desktop")
    {
        return Err(format!(
            "agent {} (pid {:?}) is already running for this asset",
            other.id, other.pid
        ));
    }
    let privileged = is_privileged();
    let caps = serde_json::to_value(capabilities(privileged)).map_err(|e| e.to_string())?;
    let agent_id = soc
        .register_agent(&asset_id, &args.mode, privileged, VERSION, &caps)
        .map_err(|e| e.to_string())?;
    let stop_file = args.db.with_file_name(STOP_FILE);
    let _ = std::fs::remove_file(&stop_file);
    let stopping = || should_stop() || stop_file.exists();
    log(
        "started",
        json!({"agent_id": agent_id, "asset_id": asset_id, "mode": args.mode, "privileged": privileged,
        "recovered_tasks": recovered_tasks, "stale_agents": stale_agents, "interrupted_responses": interrupted_responses}),
    );
    let mut realtime = if args.realtime && !args.once {
        match RealtimeFim::start(&soc, &asset_id, &format!("agent:{agent_id}")) {
            Ok(rt) => {
                log("realtime_started", json!(rt.status()));
                Some(rt)
            }
            Err(e) => {
                // Periodic FIM scanning still covers every path.
                log("realtime_unavailable", json!({"error": e.to_string()}));
                None
            }
        }
    } else {
        None
    };
    let fleet_path = fleet_device_path(&args.db);
    let mut fleet_creds = fleet::DeviceCredentials::load(&fleet_path).ok();
    if let Some(c) = &fleet_creds {
        log(
            "fleet_forwarding",
            json!({"collector": c.address, "device_id": c.device_id}),
        );
    }
    let cancel = AtomicBool::new(false);
    let mut failure: Option<String> = None;
    let mut consecutive_errors = 0;
    loop {
        if stopping() {
            log("stop_requested", json!({}));
            break;
        }
        if let Err(e) = soc.heartbeat(&agent_id) {
            failure = Some(format!("heartbeat failed: {e}"));
            break;
        }
        let ctx = MonitorContext {
            asset_id: &asset_id,
            privileged,
            cancel: &cancel,
        };
        match monitor::run_due(&soc, &ctx) {
            Ok(runs) => {
                consecutive_errors = 0;
                for r in runs {
                    log(
                        "task",
                        json!({"task": r.task, "ok": r.ok, "error": r.error}),
                    );
                }
            }
            Err(e) => {
                consecutive_errors += 1;
                log("error", json!({"error": e.to_string()}));
                if consecutive_errors >= 10 {
                    failure = Some(format!("scheduler failed 10 times in a row: {e}"));
                    break;
                }
            }
        }
        if let Some(creds) = fleet_creds.as_mut() {
            match fleet::forward(&soc, &asset_id, creds, 20) {
                Ok(r) => {
                    let _ = creds.save(&fleet_path);
                    if r.sent > 0 {
                        log("fleet_forward", json!(r));
                    }
                }
                // Not fatal: events stay queued locally and are sent later.
                Err(e) => log("fleet_forward_error", json!({"error": e.to_string()})),
            }
        }
        if args.once {
            break;
        }
        // Between ticks, process real-time file changes as they arrive
        // (one-second slices so a stop request is honoured promptly).
        for _ in 0..args.tick_secs {
            if stopping() {
                break;
            }
            match realtime.as_mut() {
                Some(rt) => match rt.pump(&soc, &asset_id, Duration::from_secs(1)) {
                    Ok(reports) => {
                        for r in reports {
                            log(
                                "realtime_change",
                                json!({"path": r.path, "created": r.created,
                                "modified": r.modified, "deleted": r.deleted, "permissions_changed": r.permissions_changed}),
                            );
                        }
                    }
                    Err(e) => {
                        log("realtime_error", json!({"error": e.to_string()}));
                        realtime = None;
                    }
                },
                None => std::thread::sleep(Duration::from_secs(1)),
            }
        }
    }
    soc.stop_agent(&agent_id, failure.as_deref())
        .map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&stop_file);
    log("stopped", json!({"agent_id": agent_id, "error": failure}));
    failure.map_or(Ok(()), Err)
}

fn fleet_device_path(db: &Path) -> PathBuf {
    db.with_file_name("fleet-device.json")
}

fn is_loopback(bind: &str) -> bool {
    bind.parse::<std::net::SocketAddr>()
        .map(|a| a.ip().is_loopback())
        .unwrap_or(false)
}

fn load_device(path: &Path) -> Result<fleet::DeviceCredentials, String> {
    fleet::DeviceCredentials::load(path)
        .map_err(|_| "this machine has not joined a collector (fleet join)".to_string())
}

fn fleet_command(args: &Args) -> Result<serde_json::Value, String> {
    let e = |e: endpoint_security::SocError| e.to_string();
    let tls_dir = args.db.with_file_name("tls");
    match args.positional.first().map(String::as_str) {
        Some("token") => {
            let addr = args
                .addr
                .as_deref()
                .ok_or("--addr host:port (as agents will reach the collector) is required")?;
            let db = open(&args.db)?;
            let identity = fleet::ServerIdentity::load_or_create(&tls_dir).map_err(e)?;
            let token = fleet::create_token(
                &Soc::new(db.connection()),
                &identity,
                addr,
                &args.label,
                args.ttl_mins,
                &args.actor,
            )
            .map_err(e)?;
            Ok(
                json!({"token": token.encode(), "expires_in_minutes": args.ttl_mins, "fingerprint": token.fingerprint,
                "note": "single use; give it to the machine's administrator over a trusted channel"}),
            )
        }
        Some("serve") => {
            let bind = args.bind.as_deref().ok_or("--bind host:port is required")?;
            if !is_loopback(bind) && !args.allow_network {
                return Err("binding beyond loopback exposes the collector on the network; pass --allow-network to confirm".into());
            }
            drop(open(&args.db)?); // migrate before serving
            let identity = fleet::ServerIdentity::load_or_create(&tls_dir).map_err(e)?;
            let listener = std::net::TcpListener::bind(bind).map_err(|err| err.to_string())?;
            log(
                "fleet_serving",
                json!({"bind": listener.local_addr().map(|a| a.to_string()).unwrap_or_default(),
                "fingerprint": identity.fingerprint(), "tls": "1.3",
                "auth": "single-use token, then per-device Ed25519 signatures"}),
            );
            let stop = std::sync::Arc::new(AtomicBool::new(false));
            let stop_file = args.db.with_file_name(STOP_FILE);
            let watcher = stop.clone();
            std::thread::spawn(move || loop {
                if stop_file.exists() {
                    watcher.store(true, std::sync::atomic::Ordering::Relaxed);
                    let _ = std::fs::remove_file(&stop_file);
                    break;
                }
                std::thread::sleep(Duration::from_secs(1));
            });
            fleet::serve(listener, args.db.clone(), &identity, stop).map_err(e)?;
            Ok(json!({"stopped": true}))
        }
        Some("devices") => {
            let db = open(&args.db)?;
            Ok(json!(fleet::devices(&Soc::new(db.connection())).map_err(e)?))
        }
        Some("audit") => {
            let db = open(&args.db)?;
            Ok(json!(
                fleet::audit_log(&Soc::new(db.connection()), 200).map_err(e)?
            ))
        }
        Some("revoke") => {
            let device = args.positional.get(1).ok_or("fleet revoke DEVICE_ID")?;
            let db = open(&args.db)?;
            fleet::revoke_device(&Soc::new(db.connection()), device, &args.actor).map_err(e)?;
            Ok(json!({"revoked": device}))
        }
        Some("join") => {
            let token =
                fleet::EnrollmentToken::parse(args.positional.get(1).ok_or("fleet join TOKEN")?)
                    .map_err(e)?;
            let id = host_identity();
            let creds = fleet::join(&token, &id.hostname, &id.os, &id.os_version).map_err(e)?;
            creds.save(&fleet_device_path(&args.db)).map_err(e)?;
            Ok(
                json!({"joined": creds.address, "device_id": creds.device_id, "asset_id": creds.asset_id}),
            )
        }
        Some("push") => {
            let path = fleet_device_path(&args.db);
            let mut creds = load_device(&path)?;
            let db = open(&args.db)?;
            let soc = Soc::new(db.connection());
            let asset = local_asset(&soc)?;
            let report = fleet::forward(&soc, &asset, &mut creds, 100).map_err(e)?;
            creds.save(&path).map_err(e)?;
            Ok(json!(report))
        }
        Some("rotate-key") => {
            let path = fleet_device_path(&args.db);
            let mut creds = load_device(&path)?;
            fleet::rotate_key(&mut creds).map_err(e)?;
            creds.save(&path).map_err(e)?;
            Ok(json!({"rotated": creds.device_id}))
        }
        _ => Err(format!("unknown fleet action\n\n{USAGE}")),
    }
}

fn service_unit(args: &Args) -> String {
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "codetwin-agent".into());
    let db = args.db.display();
    if cfg!(windows) {
        "On Windows use the native service instead (from an Administrator prompt):\n\n  \
         codetwin-agent service install            (prints the plan)\n  \
         codetwin-agent service install --confirm  (registers and starts it)\n"
            .to_string()
    } else {
        format!(
            "# Save as /etc/systemd/system/codetwin-agent.service, then (as root):\n\
             #   systemctl daemon-reload && systemctl enable --now codetwin-agent\n\
             [Unit]\nDescription=CodeTwin Endpoint Agent\nAfter=network.target\n\n\
             [Service]\nExecStart={exe} run --mode service --db {db}\nExecStop={exe} stop --db {db}\nRestart=on-failure\nRestartSec=30\n\
             NoNewPrivileges=yes\nProtectSystem=full\nPrivateTmp=yes\n\n\
             [Install]\nWantedBy=multi-user.target\n"
        )
    }
}

#[cfg(windows)]
fn service_command(args: &Args) -> Result<serde_json::Value, String> {
    let db = if args.db_given {
        args.db.clone()
    } else {
        winsvc::default_service_db()
    };
    match args.positional.first().map(String::as_str) {
        Some("status") | None => winsvc::status(),
        Some("install") => {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            let plan = winsvc::install_plan(&exe, &db);
            if !args.confirm {
                return Ok(json!({"dry_run": true, "plan": plan,
                    "next": "review the plan, then rerun from an Administrator prompt with --confirm"}));
            }
            if !is_privileged() {
                return Err("installing the service needs an elevated (Administrator) prompt; the agent does not elevate itself".into());
            }
            // Explicit enrollment of this machine into the service database.
            let database = open(&db)?;
            let id = host_identity();
            Soc::new(database.connection())
                .enroll_local_asset(&id.hostname, &id.os, &id.os_version, &args.actor)
                .map_err(|e| e.to_string())?;
            drop(database);
            winsvc::install(&exe, &db)?;
            let started = winsvc::start()?;
            Ok(json!({"installed": true, "plan": plan, "status": started}))
        }
        Some("uninstall") => winsvc::uninstall(),
        Some("start") => winsvc::start(),
        Some("stop") => winsvc::stop(),
        Some("restart") => winsvc::restart(),
        Some(other) => Err(format!("unknown service action {other}\n\n{USAGE}")),
    }
}

#[cfg(not(windows))]
fn service_command(_args: &Args) -> Result<serde_json::Value, String> {
    Err("native service control is Windows-only; on Linux install the systemd unit from `codetwin-agent service-unit`".into())
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    let result = match args.command.as_str() {
        "enroll" => open(&args.db).and_then(|db| {
            let id = host_identity();
            let asset = Soc::new(db.connection())
                .enroll_local_asset(&id.hostname, &id.os, &id.os_version, &args.actor)
                .map_err(|e| e.to_string())?;
            log("enrolled", json!(asset));
            Ok(())
        }),
        "run" => run(&args, &|| false),
        #[cfg(windows)]
        "service-host" => {
            let mut service_args = args.clone();
            service_args.mode = "service".into();
            winsvc::run_as_service(Box::new(move |stop| run(&service_args, stop)))
        }
        "fleet" => fleet_command(&args).map(|v| {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        }),
        "service" => service_command(&args).map(|v| {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
        }),
        "stop" => std::fs::write(args.db.with_file_name(STOP_FILE), b"stop")
            .map(|_| log("stop_requested", json!({"db": args.db})))
            .map_err(|e| e.to_string()),
        "status" => open(&args.db).and_then(|db| {
            let soc = Soc::new(db.connection());
            let overview = soc.overview().map_err(|e| e.to_string())?;
            let tasks = monitor::tasks(soc.conn).map_err(|e| e.to_string())?;
            let realtime = realtime::last_status(&soc).map_err(|e| e.to_string())?;
            #[cfg(windows)]
            let service = winsvc::status().unwrap_or_else(|e| json!({"error": e}));
            #[cfg(not(windows))]
            let service = json!({"native_service": "not applicable (use systemd)"});
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({"overview": overview, "tasks": tasks,
                    "fim_realtime": realtime, "windows_service": service}))
                .unwrap_or_default()
            );
            Ok(())
        }),
        "capabilities" => {
            let p = is_privileged();
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &json!({"privileged": p, "capabilities": capabilities(p)})
                )
                .unwrap_or_default()
            );
            Ok(())
        }
        "fim-add" => open(&args.db).and_then(|db| {
            let path = args.positional.first().ok_or("fim-add needs a path")?;
            let added = endpoint_security::fim::add_path(
                db.connection(),
                path,
                true,
                args.exclusions.clone(),
                &args.actor,
            )
            .map_err(|e| e.to_string())?;
            log("fim_path_added", json!(added));
            Ok(())
        }),
        "fim-list" => open(&args.db).and_then(|db| {
            let paths =
                endpoint_security::fim::paths(db.connection()).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&paths).unwrap_or_default()
            );
            Ok(())
        }),
        "service-unit" => {
            println!("{}", service_unit(&args));
            Ok(())
        }
        other => Err(format!("unknown command {other}\n\n{USAGE}")),
    };
    if let Err(e) = result {
        eprintln!("codetwin-agent: {e}");
        std::process::exit(1);
    }
}
