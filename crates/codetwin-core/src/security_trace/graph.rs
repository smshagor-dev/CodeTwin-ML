//! Interprocedural call graph over indexed function symbols. Every edge records how it was
//! resolved; a call that cannot be tied to one definition is kept as `unresolved` (with the
//! project definitions it might reach as candidates) and is never followed as if resolved.
use std::collections::{BTreeMap, BTreeSet, HashMap};

use reference_indexer::facts::{BindingFact, ContainerBindingFact, FileFacts, Receiver, TypeFact};
use serde::{Deserialize, Serialize};

use crate::deterministic_id;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FnNode {
    pub symbol_id: String,
    pub name: String,
    /// `Owner.name` when the function belongs to a type.
    pub label: String,
    pub owner: Option<String>,
    pub file_id: String,
    pub path: String,
    pub language: String,
    pub start_line: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CallEdge {
    pub id: String,
    pub caller: String,
    pub callee: Option<String>,
    pub callee_label: String,
    pub path: String,
    pub line: usize,
    pub column: usize,
    /// resolved | candidate | unresolved
    pub status: String,
    pub resolution: String,
    pub confidence: f64,
    pub candidates: Vec<String>,
    pub evidence: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct GraphStats {
    pub functions: usize,
    pub resolved: usize,
    pub candidate: usize,
    pub unresolved: usize,
    pub external: usize,
}

#[derive(Debug, Clone, Default)]
pub struct CallGraph {
    pub nodes: BTreeMap<String, FnNode>,
    pub edges: BTreeMap<String, Vec<CallEdge>>,
    pub stats: GraphStats,
    /// Project types extending an ORM base model, by name.
    pub models: BTreeSet<String>,
}

pub(crate) struct SourceFile {
    pub id: String,
    pub path: String,
    pub language: String,
    pub facts: FileFacts,
}

pub(crate) struct SymbolRow {
    pub id: String,
    pub file_id: String,
    pub kind: String,
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
}

/// An import target: resolved project files, or a module outside the project.
enum Module {
    Files(Vec<usize>),
    External,
}

struct Resolver<'a> {
    files: &'a [SourceFile],
    by_id: HashMap<&'a str, usize>,
    by_path: HashMap<&'a str, usize>,
    nodes: &'a BTreeMap<String, FnNode>,
    /// (file index, owner, method) -> symbol
    methods: HashMap<(usize, String, String), String>,
    /// (file index, name) -> top-level function symbol
    functions: HashMap<(usize, String), String>,
    /// method name -> labels of every owned definition, for unresolved candidates
    method_names: HashMap<String, Vec<String>>,
    types: HashMap<String, Vec<(usize, usize)>>,
    /// Resolved JS/TS imports already in the index: (source file, specifier) -> target file.
    indexed_imports: &'a HashMap<(String, String), String>,
    models: &'a BTreeSet<String>,
    /// Container registrations: (file index, binding).
    container: Vec<(usize, &'a ContainerBindingFact)>,
    /// Service providers listed in `bootstrap/providers.php` or `config/app.php`.
    registered_providers: BTreeSet<String>,
}

/// Calls whose result types are inferred through at most this many nested call results.
const MAX_RESULT_DEPTH: usize = 3;

#[derive(Clone)]
struct Target {
    symbol: String,
    status: &'static str,
    resolution: String,
    confidence: f64,
}

enum Outcome {
    Edge(Target),
    Unresolved(String, Vec<String>),
    External,
}

fn normalize(parts: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for p in parts.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            p => out.push(p),
        }
    }
    out.join("/")
}

fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(d, _)| d)
}

fn is_js(language: &str) -> bool {
    matches!(language, "JavaScript" | "TypeScript" | "TypeScript TSX")
}

fn is_callable(kind: &str) -> bool {
    let k = kind.to_ascii_lowercase();
    k.contains("function") || k.contains("method") || k.contains("constructor")
}

impl<'a> Resolver<'a> {
    fn type_fact(&self, at: (usize, usize)) -> &'a TypeFact {
        &self.files[at.0].facts.types[at.1]
    }

    fn label(&self, symbol: &str) -> String {
        self.nodes
            .get(symbol)
            .map_or_else(|| symbol.to_string(), |n| n.label.clone())
    }

    fn edge(
        symbol: String,
        status: &'static str,
        resolution: impl Into<String>,
        confidence: f64,
    ) -> Outcome {
        Outcome::Edge(Target {
            symbol,
            status,
            resolution: resolution.into(),
            confidence,
        })
    }

    fn module_files(&self, from: usize, module: &str, member: &str) -> Module {
        let file = &self.files[from];
        if let Some(target) = self
            .indexed_imports
            .get(&(file.id.clone(), module.to_string()))
            .and_then(|t| self.by_id.get(t.as_str()))
        {
            return Module::Files(vec![*target]);
        }
        let mut hits = Vec::new();
        match file.language.as_str() {
            "PHP" => {
                // `App\Repositories\WalletRepository`: the namespace holds the type.
                let ns = module.rsplit_once('\\').map_or("", |(ns, _)| ns);
                for (i, f) in self.files.iter().enumerate() {
                    if f.language == "PHP"
                        && f.facts.namespace.as_deref() == Some(ns)
                        && f.facts.types.iter().any(|t| t.name == member)
                    {
                        hits.push(i);
                    }
                }
            }
            "Python" => {
                let base = if let Some(rel) = module.strip_prefix('.') {
                    let ups = rel.chars().take_while(|c| *c == '.').count();
                    let mut dir = dir_of(&file.path).to_string();
                    for _ in 0..ups {
                        dir = dir_of(&dir).to_string();
                    }
                    normalize(&format!(
                        "{dir}/{}",
                        rel.trim_start_matches('.').replace('.', "/")
                    ))
                } else {
                    module.replace('.', "/")
                };
                let matches = |f: &SourceFile, candidate: &str| {
                    f.path == candidate || f.path.ends_with(&format!("/{candidate}"))
                };
                for candidate in [format!("{base}.py"), format!("{base}/__init__.py")] {
                    for (i, f) in self.files.iter().enumerate() {
                        if matches(f, &candidate) {
                            hits.push(i);
                        }
                    }
                }
                // `from package import module` names a module file, not a member.
                if !member.is_empty() {
                    let sub = format!("{base}/{member}.py");
                    let has_member = hits.iter().any(|i| {
                        let f = &self.files[*i].facts;
                        f.types.iter().any(|t| t.name == member)
                            || f.bindings.iter().any(|b| b.top_level && b.name == member)
                    });
                    if !has_member {
                        for (i, f) in self.files.iter().enumerate() {
                            if matches(f, &sub) {
                                hits.push(i);
                            }
                        }
                    }
                }
            }
            "JavaScript" | "TypeScript" | "TypeScript TSX" => {
                if module.starts_with('.') {
                    let base = normalize(&format!("{}/{module}", dir_of(&file.path)));
                    for ext in [
                        "",
                        ".ts",
                        ".tsx",
                        ".js",
                        ".jsx",
                        ".mjs",
                        ".cjs",
                        "/index.ts",
                        "/index.js",
                    ] {
                        if let Some(i) = self.by_path.get(format!("{base}{ext}").as_str()) {
                            hits.push(*i);
                            break;
                        }
                    }
                }
            }
            "Go" => {
                let last = module.rsplit('/').next().unwrap_or_default();
                for (i, f) in self.files.iter().enumerate() {
                    let d = dir_of(&f.path);
                    if f.language == "Go"
                        && f.facts.namespace.as_deref() == Some(last)
                        && (d == last || d.ends_with(&format!("/{last}")))
                    {
                        hits.push(i);
                    }
                }
            }
            "Rust" => {
                for (i, f) in self.files.iter().enumerate() {
                    if f.language == "Rust" && f.facts.types.iter().any(|t| t.name == member) {
                        hits.push(i);
                    }
                }
            }
            _ => {}
        }
        hits.sort_unstable();
        hits.dedup();
        if hits.is_empty() {
            Module::External
        } else {
            Module::Files(hits)
        }
    }

    /// Resolves a type name as seen from `from`: the definitions, how they were found and
    /// whether that is exact (`resolved`) or only a name match (`candidate`).
    fn resolve_type(
        &self,
        from: usize,
        name: &str,
    ) -> Option<(Vec<(usize, usize)>, String, &'static str)> {
        let file = &self.files[from];
        let same_lang = |i: usize| {
            self.files[i].language == file.language
                || (is_js(&self.files[i].language) && is_js(&file.language))
        };
        if let Some(j) = file.facts.types.iter().position(|t| t.name == name) {
            return Some((vec![(from, j)], "same_file".into(), "resolved"));
        }
        if let Some(import) = file.facts.imports.iter().find(|i| i.alias == name) {
            let member = if import.member.is_empty() || import.member == "default" {
                name
            } else {
                import.member.as_str()
            };
            match self.module_files(from, &import.module, member) {
                Module::Files(files) => {
                    let found: Vec<_> = files
                        .iter()
                        .flat_map(|f| {
                            self.files[*f]
                                .facts
                                .types
                                .iter()
                                .enumerate()
                                .filter(|(_, t)| t.name == member)
                                .map(|(j, _)| (*f, j))
                                .collect::<Vec<_>>()
                        })
                        .collect();
                    if found.len() == 1 {
                        return Some((found, "import".into(), "resolved"));
                    }
                    if !found.is_empty() {
                        return Some((found, "import_ambiguous".into(), "candidate"));
                    }
                }
                Module::External => return None,
            }
        }
        // Same PHP namespace or Go package needs no import.
        if let Some(ns) = &file.facts.namespace {
            let found: Vec<_> = self
                .types
                .get(name)
                .into_iter()
                .flatten()
                .copied()
                .filter(|(f, _)| {
                    self.files[*f].facts.namespace.as_ref() == Some(ns)
                        && same_lang(*f)
                        && (file.language != "Go"
                            || dir_of(&self.files[*f].path) == dir_of(&file.path))
                })
                .collect();
            if found.len() == 1 {
                return Some((found, "same_namespace".into(), "resolved"));
            }
        }
        let found: Vec<_> = self
            .types
            .get(name)
            .into_iter()
            .flatten()
            .copied()
            .filter(|(f, _)| same_lang(*f))
            .collect();
        if found.is_empty() {
            None
        } else {
            // An unimported name match is a lead, never a resolved edge.
            Some((found, "type_name_match".into(), "candidate"))
        }
    }

    /// Finds `method` on a type or its project ancestors.
    fn method_on(&self, at: (usize, usize), method: &str, depth: usize) -> Option<String> {
        let t = self.type_fact(at);
        if let Some(s) = self
            .methods
            .get(&(at.0, t.name.clone(), method.to_string()))
        {
            return Some(s.clone());
        }
        // Go/Rust methods may live in another file of the same package or crate.
        let lang = self.files[at.0].language.as_str();
        if matches!(lang, "Go" | "Rust") {
            let mut owned: Vec<_> = self
                .methods
                .iter()
                .filter(|((f, o, m), _)| {
                    o == &t.name
                        && m == method
                        && self.files[*f].language == lang
                        && (lang == "Rust"
                            || dir_of(&self.files[*f].path) == dir_of(&self.files[at.0].path))
                })
                .map(|(_, s)| s.clone())
                .collect();
            owned.sort();
            if owned.len() == 1 {
                return owned.pop();
            }
        }
        if depth >= 6 {
            return None;
        }
        for parent in &t.extends {
            if let Some((defs, _, "resolved")) = self.resolve_type(at.0, parent) {
                if let Some(s) = self.method_on(defs[0], method, depth + 1) {
                    return Some(s);
                }
            }
        }
        None
    }

    /// Method dispatch on a resolved type. Interfaces and traits go to their implementations,
    /// and only a single implementation becomes an edge, labelled `candidate`.
    fn dispatch(
        &self,
        defs: &[(usize, usize)],
        how: &str,
        status: &'static str,
        method: &str,
        confidence: f64,
    ) -> Outcome {
        if defs.len() != 1 {
            let mut c: Vec<String> = defs
                .iter()
                .filter_map(|d| self.method_on(*d, method, 0))
                .map(|s| self.label(&s))
                .collect();
            c.sort();
            return if c.is_empty() {
                Outcome::External
            } else {
                Outcome::Unresolved("ambiguous_type".into(), c)
            };
        }
        let at = defs[0];
        let t = self.type_fact(at);
        if matches!(t.kind.as_str(), "interface" | "trait") {
            if let Some(bound) = self.container_dispatch(at, how, method) {
                return bound;
            }
            let mut impls: Vec<String> = self
                .types
                .values()
                .flatten()
                .filter(|(f, _)| self.files[*f].language == self.files[at.0].language)
                .filter(|d| {
                    let x = self.type_fact(**d);
                    x.kind != "interface"
                        && (x.implements.contains(&t.name) || x.extends.contains(&t.name))
                })
                .filter_map(|d| self.method_on(*d, method, 0))
                .collect();
            impls.sort();
            impls.dedup();
            return match impls.len() {
                1 => Self::edge(
                    impls.remove(0),
                    "candidate",
                    format!("{how}+single_implementation_of_{}", t.name),
                    0.6,
                ),
                0 => Outcome::Unresolved(format!("no_implementation_of_{}", t.name), Vec::new()),
                _ => Outcome::Unresolved(
                    format!("interface_dispatch_{}", t.name),
                    impls.iter().map(|s| self.label(s)).collect(),
                ),
            };
        }
        match self.method_on(at, method, 0) {
            Some(symbol) => Self::edge(
                symbol,
                status,
                how,
                if status == "candidate" {
                    confidence.min(0.55)
                } else {
                    confidence
                },
            ),
            // A project type without this method: inherited from a framework base.
            None => Outcome::External,
        }
    }

    /// Interface dispatch through the framework container: a binding in a registered
    /// provider names the implementation the container injects. Bindings in providers that
    /// are not registered are only candidates; conflicting bindings are never followed.
    fn container_dispatch(&self, at: (usize, usize), how: &str, method: &str) -> Option<Outcome> {
        let name = &self.type_fact(at).name;
        let mut found: BTreeMap<String, (bool, String, String)> = BTreeMap::new();
        for (fi, b) in &self.container {
            if &b.abstract_type != name
                || !self
                    .resolve_type(*fi, &b.abstract_type)
                    .is_some_and(|(d, _, _)| d.contains(&at))
            {
                continue;
            }
            let Some((concrete, _, "resolved")) = self.resolve_type(*fi, &b.concrete_type) else {
                continue;
            };
            let Some(symbol) = concrete
                .first()
                .filter(|_| concrete.len() == 1)
                .and_then(|d| self.method_on(*d, method, 0))
            else {
                continue;
            };
            let provider = self.files[*fi]
                .facts
                .types
                .iter()
                .filter(|t| t.start_line <= b.line && t.end_line >= b.line)
                .min_by_key(|t| t.end_line - t.start_line)
                .map(|t| t.name.clone())
                .unwrap_or_default();
            let registered = self.registered_providers.contains(&provider);
            found.entry(symbol).or_insert((
                registered,
                b.how.clone(),
                format!("{}:{}", self.files[*fi].path, b.line),
            ));
        }
        match found.len() {
            0 => None,
            1 => {
                let (symbol, (registered, bind, location)) = found.into_iter().next()?;
                Some(if registered {
                    Self::edge(
                        symbol,
                        "resolved",
                        format!("{how}+container_{bind}@{location}"),
                        0.85,
                    )
                } else {
                    Self::edge(
                        symbol,
                        "candidate",
                        format!("{how}+unregistered_provider_{bind}@{location}"),
                        0.55,
                    )
                })
            }
            _ => Some(Outcome::Unresolved(
                format!("conflicting_container_bindings_{name}"),
                found.keys().map(|s| self.label(s)).collect(),
            )),
        }
    }

    /// The type of a variable binding visible at `call_line` in `caller`: a typed parameter,
    /// a local instance, or a call result typed by its callee's declared return type.
    /// Returns (file whose imports resolve the type, type name, provenance, status, confidence).
    fn binding_type(
        &self,
        caller: &FnNode,
        file: usize,
        var: &str,
        call_line: usize,
        depth: usize,
    ) -> Option<(usize, String, String, &'static str, f64)> {
        let b: &BindingFact = self.files[file].facts.bindings.iter().rev().find(|b| {
            b.name == var && !b.top_level && b.line >= caller.start_line && b.line <= call_line
        })?;
        if b.how != "call_result" {
            return Some((
                file,
                b.type_name.clone(),
                format!("local_{}", b.how),
                "resolved",
                if b.how == "param" { 0.9 } else { 0.85 },
            ));
        }
        if depth >= MAX_RESULT_DEPTH {
            return None;
        }
        let (l, c) = b.from_call?;
        let call = self.files[file]
            .facts
            .calls
            .iter()
            .find(|x| x.line == l && x.column == c)?;
        let Outcome::Edge(target) = self.resolve_at(caller, file, call, depth + 1) else {
            return None;
        };
        let callee = self.nodes.get(&target.symbol)?;
        let ci = *self.by_id.get(callee.file_id.as_str())?;
        let ret = self.files[ci]
            .facts
            .returns
            .iter()
            .find(|r| r.name == callee.name && r.owner == callee.owner)?;
        Some((
            ci,
            ret.type_name.clone(),
            format!("return_type_of_{}", callee.label),
            target.status,
            target.confidence * 0.9,
        ))
    }

    fn by_type_name(
        &self,
        from: usize,
        type_name: &str,
        how: &str,
        method: &str,
        confidence: f64,
    ) -> Outcome {
        match self.resolve_type(from, type_name) {
            Some((defs, found, status)) => {
                self.dispatch(&defs, &format!("{how}:{found}"), status, method, confidence)
            }
            None => Outcome::External,
        }
    }

    /// A call on a receiver of unknown type: unresolved when some project type defines the
    /// method (it might be the target), otherwise treated as a library call.
    fn untyped(&self, method: &str, reason: &str) -> Outcome {
        match self.method_names.get(method) {
            Some(c) if !c.is_empty() => {
                let mut c = c.clone();
                c.sort();
                c.dedup();
                c.truncate(8);
                Outcome::Unresolved(reason.into(), c)
            }
            _ => Outcome::External,
        }
    }

    fn field_type(
        &self,
        owner: (usize, usize),
        field: &str,
        depth: usize,
    ) -> Option<(String, String, usize)> {
        let t = self.type_fact(owner);
        if let Some(f) = t.fields.iter().find(|f| f.name == field) {
            return Some((f.type_name.clone(), f.how.clone(), owner.0));
        }
        if depth >= 6 {
            return None;
        }
        for parent in &t.extends {
            if let Some((defs, _, "resolved")) = self.resolve_type(owner.0, parent) {
                if let Some(x) = self.field_type(defs[0], field, depth + 1) {
                    return Some(x);
                }
            }
        }
        None
    }

    /// An edge reached through a candidate step can be no stronger than a candidate.
    fn cap(outcome: Outcome, status: &'static str) -> Outcome {
        match outcome {
            Outcome::Edge(mut t) if status == "candidate" && t.status == "resolved" => {
                t.status = "candidate";
                t.confidence = t.confidence.min(0.55);
                Outcome::Edge(t)
            }
            other => other,
        }
    }

    fn resolve(
        &self,
        caller: &FnNode,
        file: usize,
        call: &reference_indexer::facts::CallSite,
    ) -> Outcome {
        self.resolve_at(caller, file, call, 0)
    }

    fn resolve_at(
        &self,
        caller: &FnNode,
        file: usize,
        call: &reference_indexer::facts::CallSite,
        depth: usize,
    ) -> Outcome {
        let facts = &self.files[file].facts;
        let language = self.files[file].language.as_str();
        let owner = caller
            .owner
            .as_ref()
            .and_then(|o| {
                facts
                    .types
                    .iter()
                    .position(|t| &t.name == o)
                    .map(|j| (file, j))
            })
            .or_else(|| {
                caller.owner.as_ref().and_then(|o| {
                    self.resolve_type(file, o)
                        .filter(|(d, _, s)| d.len() == 1 && *s == "resolved")
                        .map(|(d, _, _)| d[0])
                })
            });
        let name = call.name.as_str();
        match &call.receiver {
            Receiver::None => {
                if let Some(s) = self.functions.get(&(file, name.to_string())) {
                    return Self::edge(s.clone(), "resolved", "same_file_function", 0.95);
                }
                if let Some(import) = facts.imports.iter().find(|i| i.alias == name) {
                    let member = if import.member.is_empty() {
                        name
                    } else {
                        import.member.as_str()
                    };
                    if let Module::Files(files) = self.module_files(file, &import.module, member) {
                        let hits: Vec<_> = files
                            .iter()
                            .filter_map(|f| self.functions.get(&(*f, member.to_string())))
                            .collect();
                        if hits.len() == 1 {
                            return Self::edge(hits[0].clone(), "resolved", "import_binding", 0.9);
                        }
                    }
                }
                // Python instantiation `Service(...)` runs the constructor.
                if language == "Python" {
                    if let Some((defs, how, status)) = self.resolve_type(file, name) {
                        if defs.len() == 1 {
                            if let Some(s) = self.method_on(defs[0], "__init__", 0) {
                                return Self::edge(s, status, format!("constructor:{how}"), 0.85);
                            }
                        }
                    }
                }
                if language == "Go" {
                    let mut hits: Vec<_> = self
                        .functions
                        .iter()
                        .filter(|((f, n), _)| {
                            n == name
                                && self.files[*f].language == "Go"
                                && dir_of(&self.files[*f].path) == dir_of(&self.files[file].path)
                        })
                        .map(|(_, s)| s.clone())
                        .collect();
                    if hits.len() == 1 {
                        return Self::edge(
                            hits.remove(0),
                            "resolved",
                            "same_package_function",
                            0.9,
                        );
                    }
                }
                Outcome::External
            }
            Receiver::SelfRef => match owner {
                Some(at) => self.dispatch(&[at], "self_method", "resolved", name, 0.95),
                None => Outcome::External,
            },
            Receiver::SelfField(field) => {
                let Some(at) = owner else {
                    return self.untyped(name, "field_without_owner_type");
                };
                match self.field_type(at, field, 0) {
                    Some((ty, how, declared_in)) => {
                        let confidence = match how.as_str() {
                            "declared" | "promoted" | "constructor_param" => 0.9,
                            "assigned_new" => 0.85,
                            _ => 0.75,
                        };
                        self.by_type_name(
                            declared_in,
                            &ty,
                            &format!("typed_field_{how}"),
                            name,
                            confidence,
                        )
                    }
                    None => self.untyped(name, &format!("untyped_field_{field}")),
                }
            }
            Receiver::Type(t) => {
                if t == "parent" {
                    return match owner.map(|at| self.type_fact(at).extends.clone()) {
                        Some(ext) if !ext.is_empty() => {
                            self.by_type_name(file, &ext[0], "parent_call", name, 0.9)
                        }
                        _ => Outcome::External,
                    };
                }
                self.by_type_name(file, t, "static_call", name, 0.9)
            }
            Receiver::New(t) => match self.resolve_type(file, t) {
                Some((defs, how, status)) if defs.len() == 1 => match self
                    .method_on(defs[0], name, 0)
                {
                    Some(symbol) => Self::edge(symbol, status, format!("constructor:{how}"), 0.9),
                    None => Outcome::External,
                },
                _ => Outcome::External,
            },
            Receiver::Name(var) => {
                // A typed parameter, a local instance, or a call result typed by its callee.
                if let Some((ctx, ty, how, status, confidence)) =
                    self.binding_type(caller, file, var, call.line, depth)
                {
                    return Self::cap(self.by_type_name(ctx, &ty, &how, name, confidence), status);
                }
                if facts.bindings.iter().any(|b| {
                    &b.name == var
                        && !b.top_level
                        && b.how == "call_result"
                        && b.line >= caller.start_line
                        && b.line <= call.line
                }) {
                    return self.untyped(name, &format!("untyped_call_result_{var}"));
                }
                if let Some(import) = facts.imports.iter().find(|i| &i.alias == var) {
                    let member = if import.member.is_empty() || import.member == "default" {
                        var.as_str()
                    } else {
                        import.member.as_str()
                    };
                    let Module::Files(files) = self.module_files(file, &import.module, member)
                    else {
                        return Outcome::External;
                    };
                    let functions: Vec<_> = files
                        .iter()
                        .filter_map(|f| self.functions.get(&(*f, name.to_string())))
                        .collect();
                    // Imported module-level instance: `cashback_controller.claim()`.
                    for f in &files {
                        if let Some(b) = self.files[*f]
                            .facts
                            .bindings
                            .iter()
                            .find(|b| b.top_level && b.name == member)
                        {
                            return self.by_type_name(
                                *f,
                                &b.type_name,
                                "imported_instance",
                                name,
                                0.85,
                            );
                        }
                    }
                    // Module namespace: `svc.run()`, `pkg.Func()`, `from pkg import module`.
                    if functions.len() == 1
                        && files
                            .iter()
                            .all(|f| !self.files[*f].facts.types.iter().any(|t| t.name == member))
                    {
                        return Self::edge(functions[0].clone(), "resolved", "module_member", 0.9);
                    }
                    // Imported class used statically.
                    return self.by_type_name(file, var, "static_call", name, 0.85);
                }
                if let Some(b) = facts
                    .bindings
                    .iter()
                    .find(|b| b.top_level && &b.name == var)
                {
                    return self.by_type_name(file, &b.type_name, "module_instance", name, 0.85);
                }
                if let Some((defs, how, status)) = self.resolve_type(file, var) {
                    return self.dispatch(&defs, &format!("static_call:{how}"), status, name, 0.85);
                }
                self.untyped(name, &format!("untyped_receiver_{var}"))
            }
            // Laravel policy auto-discovery: `Gate::authorize('view', $order)` with `$order`
            // typed `Order` runs `OrderPolicy::view`. A naming convention that an explicit
            // `Gate::policy()` registration could override, so never more than a candidate.
            Receiver::Gate(subject) => {
                let Some((ctx, ty, how, _, confidence)) =
                    self.binding_type(caller, file, subject, call.line, depth)
                else {
                    return self.untyped(name, &format!("policy_subject_untyped_{subject}"));
                };
                let Some((defs, _, "resolved")) = self.resolve_type(ctx, &ty) else {
                    return self.untyped(name, &format!("policy_subject_untyped_{subject}"));
                };
                let model = self.type_fact(defs[0]).name.clone();
                let policy = format!("{model}Policy");
                let policies: Vec<_> = self
                    .types
                    .get(&policy)
                    .into_iter()
                    .flatten()
                    .copied()
                    .filter(|(f, _)| self.files[*f].language == "PHP")
                    .collect();
                match policies.as_slice() {
                    [p] => match self.method_on(*p, name, 0) {
                        Some(symbol) => Self::edge(
                            symbol,
                            "candidate",
                            format!("{how}+laravel_policy_convention_{policy}"),
                            confidence.min(0.7),
                        ),
                        None => Outcome::Unresolved(
                            format!("policy_without_ability_{policy}"),
                            Vec::new(),
                        ),
                    },
                    [] => Outcome::Unresolved(format!("no_policy_for_{model}"), Vec::new()),
                    _ => Outcome::Unresolved(format!("ambiguous_policy_{policy}"), Vec::new()),
                }
            }
            // Unknown expression receiver: only a lead when the project defines the method.
            Receiver::Chain => {
                // A chain started from a framework facade or an ORM model is a query builder.
                if let Some(root) = &call.chain_root {
                    if self.models.contains(root) || self.resolve_type(file, root).is_none() {
                        return Outcome::External;
                    }
                }
                self.untyped(name, "expression_receiver")
            }
            Receiver::Dynamic => Outcome::Unresolved(
                if name == "<dynamic>" {
                    "dynamic_method_name".into()
                } else {
                    format!("dynamic_{name}")
                },
                Vec::new(),
            ),
        }
    }
}

pub(crate) fn build(
    files: &[SourceFile],
    symbols: &[SymbolRow],
    indexed_imports: &HashMap<(String, String), String>,
) -> CallGraph {
    let by_id: HashMap<&str, usize> = files
        .iter()
        .enumerate()
        .map(|(i, f)| (f.id.as_str(), i))
        .collect();
    let by_path: HashMap<&str, usize> = files
        .iter()
        .enumerate()
        .map(|(i, f)| (f.path.as_str(), i))
        .collect();
    let callables: Vec<&SymbolRow> = symbols.iter().filter(|s| is_callable(&s.kind)).collect();
    let mut nodes = BTreeMap::new();
    let mut methods = HashMap::new();
    let mut functions = HashMap::new();
    let mut method_names: HashMap<String, Vec<String>> = HashMap::new();
    let mut by_file: HashMap<usize, Vec<String>> = HashMap::new();
    for s in &callables {
        let Some(&fi) = by_id.get(s.file_id.as_str()) else {
            continue;
        };
        let f = &files[fi];
        // Functions nested inside another function are closures, not methods.
        let nested = callables.iter().any(|o| {
            o.file_id == s.file_id
                && o.id != s.id
                && o.start_line < s.start_line
                && o.end_line >= s.end_line
        });
        let owner = if nested {
            None
        } else {
            f.facts
                .methods
                .iter()
                .find(|m| {
                    m.name == s.name
                        && m.start_line <= s.start_line + 1
                        && m.end_line + 1 >= s.end_line
                })
                .map(|m| m.owner.clone())
                .or_else(|| {
                    f.facts
                        .types
                        .iter()
                        .filter(|t| t.start_line <= s.start_line && t.end_line >= s.end_line)
                        .min_by_key(|t| t.end_line - t.start_line)
                        .map(|t| t.name.clone())
                })
        };
        let label = owner
            .as_ref()
            .map_or_else(|| s.name.clone(), |o| format!("{o}.{}", s.name));
        match &owner {
            Some(o) => {
                methods.insert((fi, o.clone(), s.name.clone()), s.id.clone());
                method_names
                    .entry(s.name.clone())
                    .or_default()
                    .push(label.clone());
            }
            None if !nested => {
                functions.insert((fi, s.name.clone()), s.id.clone());
            }
            None => {}
        }
        by_file.entry(fi).or_default().push(s.id.clone());
        nodes.insert(
            s.id.clone(),
            FnNode {
                symbol_id: s.id.clone(),
                name: s.name.clone(),
                label,
                owner,
                file_id: s.file_id.clone(),
                path: f.path.clone(),
                language: f.language.clone(),
                start_line: s.start_line,
                end_line: s.end_line,
            },
        );
    }
    let mut types: HashMap<String, Vec<(usize, usize)>> = HashMap::new();
    let mut models = BTreeSet::new();
    for (i, f) in files.iter().enumerate() {
        for (j, t) in f.facts.types.iter().enumerate() {
            types.entry(t.name.clone()).or_default().push((i, j));
            if t.extends
                .iter()
                .any(|e| matches!(e.as_str(), "Model" | "BaseModel" | "Authenticatable"))
            {
                models.insert(t.name.clone());
            }
        }
    }
    let resolver = Resolver {
        files,
        by_id,
        by_path,
        nodes: &nodes,
        methods,
        functions,
        method_names,
        types,
        indexed_imports,
        models: &models,
        container: files
            .iter()
            .enumerate()
            .flat_map(|(i, f)| f.facts.container_bindings.iter().map(move |b| (i, b)))
            .collect(),
        registered_providers: files
            .iter()
            .filter(|f| {
                f.path.ends_with("bootstrap/providers.php") || f.path.ends_with("config/app.php")
            })
            .flat_map(|f| f.facts.class_refs.iter().cloned())
            .collect(),
    };
    let mut edges: BTreeMap<String, Vec<CallEdge>> = BTreeMap::new();
    let mut stats = GraphStats {
        functions: nodes.len(),
        ..GraphStats::default()
    };
    for (fi, f) in files.iter().enumerate() {
        let Some(symbols) = by_file.get(&fi) else {
            continue;
        };
        for call in &f.facts.calls {
            // The innermost function containing the call is the caller.
            let Some(caller) = symbols
                .iter()
                .filter_map(|s| nodes.get(s))
                .filter(|n| n.start_line <= call.line && n.end_line >= call.line)
                .min_by_key(|n| n.end_line - n.start_line)
            else {
                continue;
            };
            let id = deterministic_id(
                "p24-call-edge",
                &[
                    &caller.symbol_id,
                    &call.line.to_string(),
                    &call.column.to_string(),
                    &call.name,
                ],
            );
            let edge = match resolver.resolve(caller, fi, call) {
                Outcome::External => {
                    stats.external += 1;
                    continue;
                }
                Outcome::Edge(t) if t.symbol == caller.symbol_id => continue,
                Outcome::Edge(t) => {
                    if t.status == "resolved" {
                        stats.resolved += 1;
                    } else {
                        stats.candidate += 1;
                    }
                    CallEdge {
                        id,
                        caller: caller.symbol_id.clone(),
                        callee_label: resolver.label(&t.symbol),
                        callee: Some(t.symbol),
                        path: f.path.clone(),
                        line: call.line,
                        column: call.column,
                        status: t.status.into(),
                        resolution: t.resolution,
                        confidence: t.confidence,
                        candidates: Vec::new(),
                        evidence: call.evidence.clone(),
                    }
                }
                Outcome::Unresolved(reason, candidates) => {
                    stats.unresolved += 1;
                    CallEdge {
                        id,
                        caller: caller.symbol_id.clone(),
                        callee: None,
                        callee_label: call.name.clone(),
                        path: f.path.clone(),
                        line: call.line,
                        column: call.column,
                        status: "unresolved".into(),
                        resolution: reason,
                        confidence: 0.0,
                        candidates,
                        evidence: call.evidence.clone(),
                    }
                }
            };
            edges
                .entry(caller.symbol_id.clone())
                .or_default()
                .push(edge);
        }
    }
    CallGraph {
        nodes,
        edges,
        stats,
        models,
    }
}
