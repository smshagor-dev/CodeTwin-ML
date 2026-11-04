//! Framework lifecycle configuration that changes what a declared route means at runtime:
//! Laravel route-file prefixes and global, group and alias middleware (`bootstrap/app.php`
//! in Laravel 11+, `app/Http/Kernel.php` before), and Next.js `middleware.ts` matchers.
//! Read from hash-verified sources only; anything not recognised is simply not attributed.
use std::collections::BTreeMap;

use super::analysis::Middleware;

pub(crate) const CONFIG_FILES: [&str; 6] = [
    "bootstrap/app.php",
    "app/Http/Kernel.php",
    "middleware.ts",
    "src/middleware.ts",
    "proxy.ts",
    "src/proxy.ts",
];

#[derive(Debug, Default)]
pub(crate) struct FrameworkConfig {
    /// Laravel route file -> (URL prefix, middleware group).
    route_files: BTreeMap<String, (String, String)>,
    global: Vec<(String, String)>,
    groups: BTreeMap<String, Vec<(String, String)>>,
    aliases: BTreeMap<String, String>,
    /// Next.js middleware: (matchers, location).
    next: Option<(Vec<String>, String)>,
}

fn class_names(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("::class") {
        let head = &rest[..i];
        let start = head
            .rfind(|c: char| !(c.is_alphanumeric() || c == '_' || c == '\\'))
            .map_or(0, |k| k + 1);
        let name = head[start..].rsplit('\\').next().unwrap_or_default();
        if !name.is_empty() {
            out.push(name.to_string());
        }
        rest = &rest[i + 7..];
    }
    out
}

fn quoted(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find(['\'', '"']) {
        let q = rest[i..].chars().next().unwrap_or('\'');
        let after = &rest[i + 1..];
        let Some(end) = after.find(q) else { break };
        out.push(after[..end].to_string());
        rest = &after[end + 1..];
    }
    out
}

/// A statement that may span lines: from line `i` until parentheses and brackets balance.
fn statement(lines: &[String], i: usize) -> String {
    let mut text = String::new();
    let mut depth = 0i64;
    for l in lines.iter().skip(i).take(40) {
        text.push_str(l);
        text.push('\n');
        depth += l.matches(['(', '[']).count() as i64 - l.matches([')', ']']).count() as i64;
        if depth <= 0 {
            break;
        }
    }
    text
}

impl FrameworkConfig {
    pub(crate) fn read(sources: &BTreeMap<String, Option<Vec<String>>>) -> Self {
        let mut c = Self::default();
        if let Some(Some(lines)) = sources.get("bootstrap/app.php") {
            c.laravel_bootstrap(lines);
        }
        if let Some(Some(lines)) = sources.get("app/Http/Kernel.php") {
            c.laravel_kernel(lines);
        }
        for path in &CONFIG_FILES[2..] {
            if let Some(Some(lines)) = sources.get(*path) {
                c.next_middleware(path, lines);
                break;
            }
        }
        c
    }

    fn laravel_bootstrap(&mut self, lines: &[String]) {
        let at = |k: usize| format!("bootstrap/app.php:{}", k + 1);
        let all = lines.join("\n");
        let api_prefix = all
            .find("apiPrefix:")
            .and_then(|i| quoted(&all[i..]).into_iter().next())
            .unwrap_or_else(|| "api".into());
        for (k, l) in lines.iter().enumerate() {
            let t = l.trim();
            for (group, prefix) in [("api", api_prefix.as_str()), ("web", "")] {
                if t.starts_with(&format!("{group}:")) && t.contains("routes/") {
                    if let Some(file) = t
                        .split("routes/")
                        .nth(1)
                        .and_then(|r| r.split(['\'', '"']).next())
                    {
                        let prefix = if prefix.is_empty() {
                            String::new()
                        } else {
                            format!("/{}", prefix.trim_matches('/'))
                        };
                        self.route_files
                            .insert(format!("routes/{file}"), (prefix, group.to_string()));
                    }
                }
            }
            let Some(rest) = t.strip_prefix("$middleware->") else {
                continue;
            };
            let text = statement(lines, k);
            let call = rest.split('(').next().unwrap_or_default();
            match call {
                "append" | "prepend" | "use" => {
                    for name in class_names(&text) {
                        self.global.push((name, at(k)));
                    }
                }
                "api" | "web" => {
                    for name in class_names(&text) {
                        self.groups
                            .entry(call.to_string())
                            .or_default()
                            .push((name, at(k)));
                    }
                }
                "appendToGroup" | "prependToGroup" => {
                    if let Some(group) = quoted(&text).into_iter().next() {
                        for name in class_names(&text) {
                            self.groups
                                .entry(group.clone())
                                .or_default()
                                .push((name, at(k)));
                        }
                    }
                }
                "alias" => self.aliases_from(&text),
                _ => {}
            }
        }
    }

    fn aliases_from(&mut self, text: &str) {
        for entry in text.split(',') {
            if let (Some(alias), Some(class)) = (
                quoted(entry).into_iter().next(),
                class_names(entry).into_iter().next(),
            ) {
                self.aliases.insert(alias, class);
            }
        }
    }

    /// Laravel 10 and earlier: `$middleware`, `$middlewareGroups` and alias arrays.
    fn laravel_kernel(&mut self, lines: &[String]) {
        let at = |k: usize| format!("app/Http/Kernel.php:{}", k + 1);
        let mut group: Option<String> = None;
        let mut section = "";
        for (k, l) in lines.iter().enumerate() {
            let t = l.trim();
            if t.starts_with("protected $middleware =") {
                section = "global";
                continue;
            } else if t.starts_with("protected $middlewareGroups") {
                section = "groups";
                continue;
            } else if t.starts_with("protected $middlewareAliases")
                || t.starts_with("protected $routeMiddleware")
            {
                section = "aliases";
                continue;
            }
            match section {
                "global" if t.starts_with("];") => section = "",
                "global" => {
                    for name in class_names(t) {
                        self.global.push((name, at(k)));
                    }
                }
                "groups" if t.ends_with("=> [") => group = quoted(t).into_iter().next(),
                "groups" if t.starts_with(']') && group.is_some() => group = None,
                "groups" if t.starts_with("];") => section = "",
                "groups" => {
                    if let Some(g) = &group {
                        for name in class_names(t) {
                            self.groups
                                .entry(g.clone())
                                .or_default()
                                .push((name, at(k)));
                        }
                    }
                }
                "aliases" if t.starts_with("];") => section = "",
                "aliases" => self.aliases_from(t),
                _ => {}
            }
        }
        // The conventional RouteServiceProvider maps `routes/api.php` under `/api`.
        self.route_files
            .entry("routes/api.php".into())
            .or_insert_with(|| ("/api".into(), "api".into()));
        self.route_files
            .entry("routes/web.php".into())
            .or_insert_with(|| (String::new(), "web".into()));
    }

    fn next_middleware(&mut self, path: &str, lines: &[String]) {
        match lines.iter().position(|l| l.contains("matcher")) {
            Some(k) => {
                self.next = Some((quoted(&statement(lines, k)), format!("{path}:{}", k + 1)))
            }
            // Without a matcher, Next.js middleware runs for every route.
            None => {
                if let Some(k) = lines.iter().position(|l| {
                    l.contains("export function middleware")
                        || l.contains("export function proxy")
                        || l.contains("export default")
                }) {
                    self.next = Some((vec!["/:path*".into()], format!("{path}:{}", k + 1)));
                }
            }
        }
    }

    /// The runtime path of a declared route.
    pub(crate) fn path_for(&self, framework: &str, file: &str, template: &str) -> String {
        match (framework, self.route_files.get(file)) {
            ("laravel", Some((prefix, _)))
                if !prefix.is_empty() && !template.starts_with(&format!("{prefix}/")) =>
            {
                format!("{prefix}{}", if template == "/" { "" } else { template })
            }
            _ => template.to_string(),
        }
    }

    /// Adds middleware the framework applies outside the route declaration (ahead of the
    /// route's own), and records the class an alias such as `role:admin` resolves to.
    pub(crate) fn middleware_for(
        &self,
        framework: &str,
        file: &str,
        path: &str,
        declared: &mut Vec<Middleware>,
        kind: impl Fn(&str) -> &'static str,
    ) {
        for m in declared.iter_mut() {
            let alias = m.label.split(':').next().unwrap_or_default();
            if let Some(class) = self.aliases.get(alias) {
                m.resolved = Some(class.clone());
            }
        }
        let mut implied: Vec<Middleware> = Vec::new();
        let mut add = |label: &str, location: &str, scope: &str| {
            if !declared
                .iter()
                .chain(implied.iter())
                .any(|m| m.label == label)
            {
                implied.push(Middleware {
                    label: label.to_string(),
                    kind: kind(label).into(),
                    location: location.to_string(),
                    scope: scope.into(),
                    resolved: None,
                });
            }
        };
        match framework {
            "laravel" => {
                for (name, at) in &self.global {
                    add(name, at, "global");
                }
                if let Some((_, group)) = self.route_files.get(file) {
                    for (name, at) in self.groups.get(group).into_iter().flatten() {
                        add(name, at, "group");
                    }
                }
            }
            "nextjs" | "next" => {
                if let Some((matchers, at)) = &self.next {
                    if matchers.iter().any(|m| next_matches(m, path)) {
                        add("middleware", at, "global");
                    }
                }
            }
            _ => {}
        }
        implied.append(declared);
        *declared = implied;
    }
}

/// Next.js matcher subset: literal paths and `:param`, `:path*` or `(.*)` suffixes.
fn next_matches(matcher: &str, path: &str) -> bool {
    let m = matcher.trim_end_matches("(.*)");
    match m.find("/:") {
        Some(i) => {
            let base = &m[..i];
            path.starts_with(&format!("{base}/"))
                || (m.ends_with('*') && (path == base || base.is_empty()))
        }
        None if matcher.ends_with("(.*)") => path.starts_with(m),
        None => path == m,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src(text: &str) -> Option<Vec<String>> {
        Some(text.lines().map(str::to_string).collect())
    }

    #[test]
    fn laravel_bootstrap_prefix_global_group_and_aliases() {
        let mut s = BTreeMap::new();
        s.insert(
            "bootstrap/app.php".to_string(),
            src(r#"<?php
return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        api: __DIR__.'/../routes/api.php',
        apiPrefix: 'api',
    )
    ->withMiddleware(function (Middleware $middleware): void {
        $middleware->append(RecordRuntimeTrace::class);
        $middleware->api(append: [AuthenticateFromToken::class]);
        $middleware->alias([
            'auth.token' => RequireAuthentication::class,
            'role' => \App\Http\Middleware\EnsureRole::class,
        ]);
    })->create();"#),
        );
        let c = FrameworkConfig::read(&s);
        assert_eq!(
            c.path_for("laravel", "routes/api.php", "/orders/{id}"),
            "/api/orders/{id}"
        );
        assert_eq!(
            c.path_for("laravel", "routes/web.php", "/orders"),
            "/orders"
        );
        assert_eq!(
            c.path_for("express", "routes/api.php", "/orders"),
            "/orders"
        );
        let mut mw = vec![Middleware {
            label: "role:admin".into(),
            kind: "authorization".into(),
            location: "routes/api.php:9".into(),
            scope: "route".into(),
            resolved: None,
        }];
        c.middleware_for("laravel", "routes/api.php", "/api/x", &mut mw, |l| {
            if l.contains("Authenticate") {
                "authentication"
            } else {
                "other"
            }
        });
        let got: Vec<_> = mw
            .iter()
            .map(|m| (m.label.as_str(), m.scope.as_str(), m.resolved.as_deref()))
            .collect();
        assert_eq!(
            got,
            [
                ("RecordRuntimeTrace", "global", None),
                ("AuthenticateFromToken", "group", None),
                ("role:admin", "route", Some("EnsureRole")),
            ]
        );
        assert_eq!(mw[1].kind, "authentication");
        assert_eq!(mw[0].location, "bootstrap/app.php:8");
    }

    #[test]
    fn laravel_kernel_and_next_matchers() {
        let mut s = BTreeMap::new();
        s.insert("app/Http/Kernel.php".to_string(), src("<?php\nclass Kernel {\n    protected $middleware = [\n        \\App\\Http\\Middleware\\TrustProxies::class,\n    ];\n    protected $middlewareGroups = [\n        'api' => [\n            \\App\\Http\\Middleware\\ForceJson::class,\n        ],\n    ];\n    protected $middlewareAliases = [\n        'auth' => \\App\\Http\\Middleware\\Authenticate::class,\n    ];\n}"));
        s.insert(
            "src/middleware.ts".to_string(),
            src("export function middleware() {}\nexport const config = { matcher: [\"/admin/:path*\", \"/orders\"] };"),
        );
        let c = FrameworkConfig::read(&s);
        assert_eq!(
            c.path_for("laravel", "routes/api.php", "/users"),
            "/api/users"
        );
        assert_eq!(
            c.global.iter().map(|g| g.0.as_str()).collect::<Vec<_>>(),
            ["TrustProxies"]
        );
        assert_eq!(c.groups["api"][0].0, "ForceJson");
        assert_eq!(c.aliases["auth"], "Authenticate");
        for (path, hit) in [
            ("/admin", true),
            ("/admin/users", true),
            ("/orders", true),
            ("/orders/1", false),
            ("/api/x", false),
        ] {
            let mut mw = Vec::new();
            c.middleware_for("nextjs", "src/app/x/route.ts", path, &mut mw, |_| "other");
            assert_eq!(!mw.is_empty(), hit, "{path}");
        }
    }
}
