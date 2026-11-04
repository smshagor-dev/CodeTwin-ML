//! Harness for the P2.5 Laravel/Next.js lab (`fixtures/p25-laravel-lab`). Each `Lab` is an
//! isolated copy of the Laravel backend with its own SQLite database, served by `php -S` on
//! a free loopback port. The installed vendor tree is linked, never copied or edited.
//! Prepare once with `node scripts/p25-lab/prepare.mjs`.
#![allow(dead_code)]
use codetwin_core::security_trace::SecurityTraceService;
use codetwin_core::{Database, ProjectIndexService};
use std::{
    io::Read,
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{atomic::AtomicBool, Arc},
    time::{Duration, Instant},
};
use web_security_testing::adversarial::*;

pub const APP_KEY: &str = "base64:Y29kZXR3aW4tcDI1LWxhYi1zeW50aGV0aWMta2V5ISE=";

pub fn lab_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/p25-laravel-lab")
}
fn backend() -> PathBuf {
    lab_dir().join("backend")
}
pub fn php() -> String {
    std::env::var("CODETWIN_P25_PHP").unwrap_or_else(|_| "php".into())
}
/// OPcache flags for the lab server when the PHP install provides it. Timestamps are still
/// validated, so a patched source file is recompiled on the next request.
fn opcache_flags() -> &'static [String] {
    static FLAGS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    FLAGS.get_or_init(|| {
        let probe = |extra: &[&str]| {
            Command::new(php())
                .args(extra)
                .args([
                    "-d",
                    "opcache.enable_cli=1",
                    "-r",
                    "echo (int) extension_loaded('Zend OPcache');",
                ])
                .output()
                .is_ok_and(|o| o.stdout == b"1")
        };
        let mut flags = vec!["-d".to_string(), "opcache.enable_cli=1".into()];
        if probe(&[]) {
            flags
        } else if probe(&["-d", "zend_extension=opcache"]) {
            flags.splice(0..0, ["-d".to_string(), "zend_extension=opcache".into()]);
            flags
        } else {
            Vec::new()
        }
    })
}
fn require_prepared() {
    assert!(
        backend().join("vendor/autoload.php").is_file(),
        "P2.5 lab is not prepared: run `node scripts/p25-lab/prepare.mjs` (needs PHP 8.2+, Composer, Node 22+)"
    );
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Minimal HTTP/1.0 GET used only to wait for readiness (no scanner code involved).
pub fn http_status(port: u16, path: &str) -> Option<u16> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
    use std::io::Write;
    write!(s, "GET {path} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n").ok()?;
    let mut head = [0u8; 12];
    s.read_exact(&mut head).ok()?;
    std::str::from_utf8(&head[9..12]).ok()?.parse().ok()
}
fn wait_ready(port: u16, path: &str, server: &mut Child, what: &str) {
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(90) {
        if let Ok(Some(status)) = server.try_wait() {
            panic!("{what} exited during startup: {status}");
        }
        if http_status(port, path).is_some_and(|s| s < 500) {
            return;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    panic!("{what} did not become ready on port {port}");
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let name = e.file_name();
        let target = to.join(&name);
        let ty = e.file_type().unwrap();
        if ty.is_dir() {
            if name == "vendor" {
                continue;
            }
            copy_tree(&e.path(), &target);
        } else if ty.is_file() {
            let n = name.to_string_lossy();
            // Runtime artefacts of a previous local run never enter a fresh copy.
            if n.ends_with(".sqlite")
                || n.ends_with(".jsonl")
                || n == "packages.php"
                || n == "services.php"
            {
                continue;
            }
            std::fs::copy(e.path(), target).unwrap();
        }
    }
}
fn link_vendor(root: &Path) {
    let target = backend().join("vendor").canonicalize().unwrap();
    let link = root.join("vendor");
    #[cfg(windows)]
    {
        // A directory junction needs no elevation, unlike a Windows symbolic link.
        let status = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "could not link the shared vendor tree");
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(&target, &link).unwrap();
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Variant {
    Vulnerable,
    Fixed,
}

/// An isolated, migrated, indexed copy of the Laravel lab and its running server.
pub struct Lab {
    pub root: PathBuf,
    pub port: u16,
    pub db: Database,
    pub project: String,
    server: Child,
}
impl Lab {
    pub fn start(tag: &str, variant: Variant) -> Self {
        require_prepared();
        let root = std::env::temp_dir().join(format!(
            "codetwin-p25-{}-{tag}-{}",
            std::process::id(),
            now_ms()
        ));
        copy_tree(&backend(), &root);
        if variant == Variant::Fixed {
            copy_tree(&lab_dir().join("variants/fixed/backend"), &root);
        }
        link_vendor(&root);
        let sqlite = root.join("database/lab.sqlite");
        std::fs::write(&sqlite, b"").unwrap();
        let env = Self::env(&sqlite);
        let migrate = Command::new(php())
            .args([
                "artisan",
                "migrate",
                "--force",
                "--seed",
                "--no-interaction",
            ])
            .current_dir(&root)
            .envs(env.iter().cloned())
            .output()
            .expect("PHP 8.2+ is required for the P2.5 lab");
        assert!(
            migrate.status.success(),
            "migration failed: {}{}",
            String::from_utf8_lossy(&migrate.stdout),
            String::from_utf8_lossy(&migrate.stderr)
        );
        let port = free_port();
        let mut cmd = Command::new(php());
        cmd.args(opcache_flags())
            .args([
                "-S",
                &format!("127.0.0.1:{port}"),
                "-t",
                "public",
                "public/index.php",
            ])
            .current_dir(&root)
            .envs(env.iter().cloned())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // Linux runs several PHP workers so bounded concurrency reaches the database in
        // parallel; the Windows built-in server is single-process and serializes requests.
        if cfg!(unix) {
            cmd.env("PHP_CLI_SERVER_WORKERS", "4");
        }
        let mut server = cmd.spawn().expect("php -S could not start");
        wait_ready(port, "/up", &mut server, "Laravel lab");
        let db = Database::open_in_memory().unwrap();
        let project = ProjectIndexService::new(&db)
            .index_project(&root)
            .unwrap()
            .project_id;
        SecurityTraceService::new(&db)
            .refresh(&project, &AtomicBool::new(false))
            .unwrap();
        Self {
            root,
            port,
            db,
            project,
            server,
        }
    }

    fn env(sqlite: &Path) -> Vec<(String, String)> {
        [
            ("APP_ENV", "lab".to_string()),
            ("APP_DEBUG", "false".into()),
            ("APP_KEY", APP_KEY.into()),
            ("DB_CONNECTION", "sqlite".into()),
            ("DB_DATABASE", sqlite.to_string_lossy().into_owned()),
            ("CACHE_STORE", "array".into()),
            ("SESSION_DRIVER", "array".into()),
            ("LOG_CHANNEL", "null".into()),
            ("BCRYPT_ROUNDS", "4".into()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
    }

    pub fn origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn contract(&self) -> Assessment {
        contract_for(&self.origin())
    }

    /// The project's own PHPUnit suite, run inside this copy.
    pub fn tests(&self) -> ProjectTestRun {
        run_project_tests(&self.root, &self.test_command(), Duration::from_secs(300)).unwrap()
    }
    pub fn test_command(&self) -> Vec<String> {
        vec![php(), "vendor/phpunit/phpunit/phpunit".into()]
    }

    pub fn reindex(&self) {
        ProjectIndexService::new(&self.db)
            .index_project(&self.root)
            .unwrap();
        SecurityTraceService::new(&self.db)
            .refresh(&self.project, &AtomicBool::new(false))
            .unwrap();
    }

    /// Records written by the lab's test-only runtime tracing middleware.
    pub fn runtime_trace(&self) -> String {
        std::fs::read_to_string(
            self.root
                .join("storage/framework/codetwin-runtime-trace.jsonl"),
        )
        .unwrap_or_default()
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
        // Remove the link itself first so cleanup can never reach the shared vendor tree.
        let link = self.root.join("vendor");
        #[cfg(windows)]
        let _ = std::fs::remove_dir(&link);
        #[cfg(unix)]
        let _ = std::fs::remove_file(&link);
        if !link.exists() {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }
}

pub fn contract_for(origin: &str) -> Assessment {
    contract_file(origin, "contract.json")
}

/// The P2.6 contract: the P2.5 contract plus object models, a delegate, a foreign
/// administrator and the express-refund path.
pub fn ownership_contract_for(origin: &str) -> Assessment {
    contract_file(origin, "contract-ownership.json")
}

fn contract_file(origin: &str, name: &str) -> Assessment {
    let raw = std::fs::read_to_string(lab_dir().join(name))
        .unwrap()
        .replace("http://127.0.0.1:9095", origin);
    serde_json::from_str(&raw).unwrap()
}

/// The lab's Next.js frontend (`next start`), proxying `/api/*` to one Laravel lab.
pub struct Frontend {
    pub port: u16,
    server: Child,
}
impl Frontend {
    pub fn start(api: &Lab) -> Self {
        let dir = lab_dir().join("frontend");
        assert!(
            dir.join(".next/BUILD_ID").is_file(),
            "P2.5 frontend is not built: run `node scripts/p25-lab/prepare.mjs`"
        );
        let port = free_port();
        let node = std::env::var("CODETWIN_BROWSER_NODE").unwrap_or_else(|_| "node".into());
        let mut server = Command::new(node)
            .arg(dir.join("node_modules/next/dist/bin/next"))
            .args(["start", "-p", &port.to_string(), "-H", "127.0.0.1"])
            .current_dir(&dir)
            .env("LAB_API_ORIGIN", api.origin())
            .env("NEXT_TELEMETRY_DISABLED", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("Node is required for the P2.5 frontend");
        wait_ready(port, "/login", &mut server, "Next.js frontend");
        Self { port, server }
    }
    pub fn origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}
impl Drop for Frontend {
    fn drop(&mut self) {
        let _ = self.server.kill();
        let _ = self.server.wait();
    }
}

pub fn go() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}
pub fn approval(plan: &Plan) -> Approval {
    Approval {
        digest: plan.digest.clone(),
        expires_ms: now_ms() + 840_000,
        state_changes_approved: true,
    }
}
pub fn run(a: &Assessment, session: &str) -> (Plan, Report) {
    let plan = prepare(a, go()).unwrap();
    let report = execute(a, &plan, &approval(&plan), session, go()).unwrap();
    (plan, report)
}

/// (rule, test kind, identity, path) for every finding, sorted and deduplicated.
pub fn finding_keys(plan: &Plan, report: &Report) -> Vec<(String, String, String, String)> {
    let mut keys: Vec<_> = report
        .findings
        .iter()
        .map(|f| {
            let t = plan.tests.iter().find(|t| t.id == f.test_id).unwrap();
            (
                f.rule.clone(),
                t.kind.clone(),
                t.identity_id.clone(),
                t.path.clone(),
            )
        })
        .collect();
    keys.sort();
    keys.dedup();
    keys
}
