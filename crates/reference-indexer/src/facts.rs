//! Per-file structural facts for interprocedural security tracing: imports, type
//! declarations with field types, method ownership, local instance bindings and call sites
//! with their receivers. Facts describe syntax only; resolving a call to a definition is the
//! consumer's job, so nothing here guesses a call target.
use serde::{Deserialize, Serialize};
use tree_sitter::{Language, Node, Parser};

use crate::ReferenceIndexError;

pub const FACTS_VERSION: &str = "p24-facts-2";
const MAX_DEPTH: usize = 512;
const MAX_CALLS: usize = 20_000;
const MAX_EVIDENCE: usize = 160;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FileFacts {
    pub language: String,
    /// PHP namespace or Go package.
    pub namespace: Option<String>,
    pub imports: Vec<ImportFact>,
    pub types: Vec<TypeFact>,
    /// Methods whose owner is not lexically nested (Go receivers, Rust impl blocks).
    pub methods: Vec<MethodFact>,
    pub bindings: Vec<BindingFact>,
    pub calls: Vec<CallSite>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportFact {
    /// Local name the import introduces.
    pub alias: String,
    /// Imported member name (`WalletRepository`) or empty for module imports.
    pub member: String,
    /// Module specifier or fully qualified PHP namespace path.
    pub module: String,
    /// symbol | module
    pub kind: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeFact {
    pub name: String,
    /// class | interface | trait | struct
    pub kind: String,
    pub start_line: usize,
    pub end_line: usize,
    pub extends: Vec<String>,
    pub implements: Vec<String>,
    pub fields: Vec<FieldFact>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldFact {
    pub name: String,
    pub type_name: String,
    /// declared | promoted | constructor_param | assigned_new | assigned_call | container
    pub how: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodFact {
    pub owner: String,
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingFact {
    pub name: String,
    pub type_name: String,
    /// new | call
    pub how: String,
    pub line: usize,
    pub top_level: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum Receiver {
    /// `helper()`
    None,
    /// `$this->m()`, `this.m()`, `self.m()`, Go/Rust method receiver
    SelfRef,
    /// `$this->field->m()`
    SelfField(String),
    /// `Type::m()`
    Type(String),
    /// `name.m()` where `name` is an identifier (variable, module or package alias)
    Name(String),
    /// `new Type()`
    New(String),
    /// receiver is an expression of unknown type: a call result (fluent query builder),
    /// subscript or parenthesised value
    Chain,
    /// callee or method name is computed at runtime
    Dynamic,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallSite {
    pub receiver: Receiver,
    pub name: String,
    pub line: usize,
    pub column: usize,
    pub evidence: String,
}

fn language_for(name: &str) -> Result<Language, ReferenceIndexError> {
    Ok(match name {
        "TypeScript" => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        "TypeScript TSX" => tree_sitter_typescript::LANGUAGE_TSX.into(),
        "JavaScript" => tree_sitter_javascript::LANGUAGE.into(),
        "Python" => tree_sitter_python::LANGUAGE.into(),
        "PHP" => tree_sitter_php::LANGUAGE_PHP.into(),
        "Go" => tree_sitter_go::LANGUAGE.into(),
        "Rust" => tree_sitter_rust::LANGUAGE.into(),
        other => return Err(ReferenceIndexError::UnsupportedLanguage(other.to_string())),
    })
}

pub fn supports_facts(language: &str) -> bool {
    language_for(language).is_ok()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lang {
    Js,
    Python,
    Php,
    Go,
    Rust,
}

struct Walker<'a> {
    src: &'a [u8],
    lang: Lang,
    facts: FileFacts,
    /// Index into `facts.types` of the enclosing type declaration.
    class_stack: Vec<usize>,
    function_depth: usize,
    /// Receiver variable of the enclosing Go method.
    go_receiver: Option<String>,
    /// Typed constructor parameters of the enclosing constructor: (name, type).
    ctor_params: Vec<(String, String)>,
}

pub fn extract_facts(language: &str, source: &str) -> Result<FileFacts, ReferenceIndexError> {
    let ts_language = language_for(language)?;
    let lang = match language {
        "Python" => Lang::Python,
        "PHP" => Lang::Php,
        "Go" => Lang::Go,
        "Rust" => Lang::Rust,
        _ => Lang::Js,
    };
    let mut parser = Parser::new();
    parser
        .set_language(&ts_language)
        .map_err(|e| ReferenceIndexError::ParserLanguage(e.to_string()))?;
    let tree = parser
        .parse(source, None)
        .ok_or(ReferenceIndexError::ParserCancelled)?;
    let mut w = Walker {
        src: source.as_bytes(),
        lang,
        facts: FileFacts {
            language: language.to_string(),
            ..FileFacts::default()
        },
        class_stack: Vec::new(),
        function_depth: 0,
        go_receiver: None,
        ctor_params: Vec::new(),
    };
    w.visit(tree.root_node(), 0);
    w.facts.calls.sort_by_key(|c| (c.line, c.column));
    Ok(w.facts)
}

fn line(n: Node<'_>) -> usize {
    n.start_position().row + 1
}

/// Last segment of a qualified or generic type name: `\App\X`, `r.X`, `*X`, `Box<X>` -> `X`.
pub fn simple_type_name(raw: &str) -> String {
    let base = raw
        .trim()
        .trim_start_matches(['?', '*', '&'])
        .split(['<', '[', '|', ' '])
        .next()
        .unwrap_or_default();
    base.rsplit(['\\', '.', ':'])
        .next()
        .unwrap_or_default()
        .trim()
        .to_string()
}

impl<'a> Walker<'a> {
    fn text(&self, n: Node<'_>) -> String {
        n.utf8_text(self.src).unwrap_or_default().trim().to_string()
    }

    fn field_text(&self, n: Node<'_>, field: &str) -> Option<String> {
        n.child_by_field_name(field).map(|c| self.text(c))
    }

    fn evidence(&self, n: Node<'_>) -> String {
        let t = self.text(n);
        let first = t.lines().next().unwrap_or_default().trim();
        first.chars().take(MAX_EVIDENCE).collect()
    }

    fn current_type(&mut self) -> Option<&mut TypeFact> {
        let i = *self.class_stack.last()?;
        self.facts.types.get_mut(i)
    }

    fn add_field(&mut self, name: &str, type_name: &str, how: &str, at: usize) {
        let type_name = simple_type_name(type_name);
        if name.is_empty() || type_name.is_empty() {
            return;
        }
        if let Some(t) = self.current_type() {
            if !t
                .fields
                .iter()
                .any(|f| f.name == name && f.type_name == type_name)
            {
                t.fields.push(FieldFact {
                    name: name.to_string(),
                    type_name,
                    how: how.to_string(),
                    line: at,
                });
            }
        }
    }

    fn push_call(&mut self, receiver: Receiver, name: String, n: Node<'_>) {
        if self.facts.calls.len() >= MAX_CALLS {
            self.facts.truncated = true;
            return;
        }
        if name.is_empty() {
            return;
        }
        self.facts.calls.push(CallSite {
            receiver,
            name,
            line: line(n),
            column: n.start_position().column,
            evidence: self.evidence(n),
        });
    }

    fn named_children<'t>(&self, n: Node<'t>) -> Vec<Node<'t>> {
        let mut c = n.walk();
        n.named_children(&mut c).collect()
    }

    fn visit(&mut self, n: Node<'_>, depth: usize) {
        if depth > MAX_DEPTH {
            self.facts.truncated = true;
            return;
        }
        let pushed_type = self.enter_type(n);
        let is_function = matches!(
            n.kind(),
            "function_definition"
                | "function_declaration"
                | "method_declaration"
                | "method_definition"
                | "function_item"
                | "arrow_function"
                | "function_expression"
                | "anonymous_function"
                | "func_literal"
        );
        let saved_receiver = self.go_receiver.clone();
        let saved_ctor = std::mem::take(&mut self.ctor_params);
        if is_function {
            self.enter_function(n);
            self.function_depth += 1;
        } else {
            self.ctor_params = saved_ctor.clone();
        }
        match self.lang {
            Lang::Php => self.php(n),
            Lang::Js => self.js(n),
            Lang::Python => self.python(n),
            Lang::Go => self.go(n),
            Lang::Rust => self.rust(n),
        }
        let mut cursor = n.walk();
        let children: Vec<_> = n.named_children(&mut cursor).collect();
        for child in children {
            self.visit(child, depth + 1);
        }
        if is_function {
            self.function_depth -= 1;
        }
        self.go_receiver = saved_receiver;
        self.ctor_params = saved_ctor;
        if pushed_type {
            self.class_stack.pop();
        }
    }

    fn enter_type(&mut self, n: Node<'_>) -> bool {
        let kind = match (self.lang, n.kind()) {
            (Lang::Php, "class_declaration")
            | (Lang::Js, "class_declaration" | "abstract_class_declaration" | "class")
            | (Lang::Python, "class_definition") => "class",
            (Lang::Php, "interface_declaration") | (Lang::Js, "interface_declaration") => {
                "interface"
            }
            (Lang::Php, "trait_declaration") | (Lang::Rust, "trait_item") => "trait",
            (Lang::Rust, "struct_item") => "struct",
            (Lang::Go, "type_spec") => match n.child_by_field_name("type").map(|t| t.kind()) {
                Some("struct_type") => "struct",
                Some("interface_type") => "interface",
                _ => return false,
            },
            _ => return false,
        };
        let Some(name) = self.field_text(n, "name") else {
            return false;
        };
        let mut extends = Vec::new();
        let mut implements = Vec::new();
        for c in self.named_children(n) {
            match c.kind() {
                "base_clause" | "extends_clause" | "extends_type_clause" => {
                    for b in self.named_children(c) {
                        extends.push(simple_type_name(&self.text(b)));
                    }
                }
                "class_interface_clause" | "implements_clause" => {
                    for b in self.named_children(c) {
                        implements.push(simple_type_name(&self.text(b)));
                    }
                }
                "class_heritage" => {
                    for h in self.named_children(c) {
                        let target = if h.kind() == "implements_clause" {
                            &mut implements
                        } else {
                            &mut extends
                        };
                        for b in self.named_children(h) {
                            target.push(simple_type_name(&self.text(b)));
                        }
                    }
                }
                "argument_list" if self.lang == Lang::Python => {
                    for b in self.named_children(c) {
                        if matches!(b.kind(), "identifier" | "attribute") {
                            extends.push(simple_type_name(&self.text(b)));
                        }
                    }
                }
                _ => {}
            }
        }
        extends.retain(|e| !e.is_empty());
        implements.retain(|e| !e.is_empty());
        self.facts.types.push(TypeFact {
            name: simple_type_name(&name),
            kind: kind.into(),
            start_line: line(n),
            end_line: n.end_position().row + 1,
            extends,
            implements,
            fields: Vec::new(),
        });
        self.class_stack.push(self.facts.types.len() - 1);
        // Struct fields are declared inline.
        if matches!(self.lang, Lang::Go | Lang::Rust) && kind == "struct" {
            self.struct_fields(n);
        }
        true
    }

    fn struct_fields(&mut self, n: Node<'_>) {
        let mut stack = vec![n];
        while let Some(x) = stack.pop() {
            if x.kind() == "field_declaration" {
                let ty = self.field_text(x, "type").unwrap_or_default();
                let mut c = x.walk();
                let names: Vec<_> = x.children_by_field_name("name", &mut c).collect();
                for name in names {
                    let name = self.text(name);
                    self.add_field(&name, &ty, "declared", line(x));
                }
                continue;
            }
            let mut c = x.walk();
            stack.extend(x.named_children(&mut c));
        }
    }

    fn enter_function(&mut self, n: Node<'_>) {
        let name = self.field_text(n, "name").unwrap_or_default();
        match self.lang {
            Lang::Go if n.kind() == "method_declaration" => {
                if let Some(param) = n
                    .child_by_field_name("receiver")
                    .and_then(|r| r.named_child(0))
                {
                    let var = self.field_text(param, "name").unwrap_or_default();
                    let ty = self.field_text(param, "type").unwrap_or_default();
                    self.go_receiver = (!var.is_empty()).then_some(var);
                    self.facts.methods.push(MethodFact {
                        owner: simple_type_name(&ty),
                        name: name.clone(),
                        start_line: line(n),
                        end_line: n.end_position().row + 1,
                    });
                }
            }
            Lang::Rust if n.kind() == "function_item" => {
                let mut p = n.parent();
                while let Some(x) = p {
                    if x.kind() == "impl_item" {
                        let owner = self.field_text(x, "type").unwrap_or_default();
                        self.facts.methods.push(MethodFact {
                            owner: simple_type_name(&owner),
                            name: name.clone(),
                            start_line: line(n),
                            end_line: n.end_position().row + 1,
                        });
                        break;
                    }
                    if x.kind() == "function_item" {
                        break;
                    }
                    p = x.parent();
                }
            }
            _ => {}
        }
        let is_ctor = matches!(name.as_str(), "__construct" | "constructor" | "__init__");
        if !is_ctor {
            return;
        }
        let Some(params) = n.child_by_field_name("parameters") else {
            return;
        };
        for p in self.named_children(params) {
            let (pname, ptype) = match (self.lang, p.kind()) {
                (Lang::Php, "property_promotion_parameter") => {
                    let pname = self.field_text(p, "name").unwrap_or_default();
                    let ptype = self.field_text(p, "type").unwrap_or_default();
                    let pname = pname.trim_start_matches('$').to_string();
                    self.add_field(&pname, &ptype, "promoted", line(p));
                    (pname, ptype)
                }
                (Lang::Php, "simple_parameter") => (
                    self.field_text(p, "name")
                        .unwrap_or_default()
                        .trim_start_matches('$')
                        .to_string(),
                    self.field_text(p, "type").unwrap_or_default(),
                ),
                (Lang::Js, "required_parameter" | "optional_parameter") => {
                    let pname = self.field_text(p, "pattern").unwrap_or_default();
                    let ptype = self
                        .field_text(p, "type")
                        .unwrap_or_default()
                        .trim_start_matches(':')
                        .trim()
                        .to_string();
                    let has_modifier = self.named_children(p).iter().any(|c| {
                        c.kind() == "accessibility_modifier" || self.text(*c) == "readonly"
                    });
                    if has_modifier {
                        self.add_field(&pname, &ptype, "promoted", line(p));
                    }
                    (pname, ptype)
                }
                (Lang::Python, "typed_parameter") => {
                    let pname = p.named_child(0).map(|c| self.text(c)).unwrap_or_default();
                    (pname, self.field_text(p, "type").unwrap_or_default())
                }
                _ => continue,
            };
            if !pname.is_empty() && !ptype.is_empty() {
                self.ctor_params.push((pname, simple_type_name(&ptype)));
            }
        }
    }

    fn ctor_param_type(&self, name: &str) -> Option<String> {
        self.ctor_params
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, t)| t.clone())
    }

    /// Records `this.x = <rhs>` and `x = <rhs>` bindings with the instantiated type.
    fn assignment(
        &mut self,
        target_field: Option<String>,
        target_var: Option<String>,
        rhs: Node<'_>,
        at: usize,
    ) {
        let (ty, how) = match (self.lang, rhs.kind()) {
            (Lang::Php, "object_creation_expression") => (
                rhs.named_child(0).map(|c| self.text(c)).unwrap_or_default(),
                "assigned_new",
            ),
            (Lang::Js, "new_expression") => (
                self.field_text(rhs, "constructor").unwrap_or_default(),
                "assigned_new",
            ),
            (Lang::Php, "function_call_expression") => {
                let f = self.field_text(rhs, "function").unwrap_or_default();
                let args = self.field_text(rhs, "arguments").unwrap_or_default();
                if matches!(f.as_str(), "app" | "resolve" | "make") && args.contains("::class") {
                    let inner = args
                        .trim_start_matches('(')
                        .split("::class")
                        .next()
                        .unwrap_or_default()
                        .to_string();
                    (inner, "container")
                } else {
                    return;
                }
            }
            (Lang::Python, "call") => {
                let f = rhs
                    .child_by_field_name("function")
                    .filter(|f| matches!(f.kind(), "identifier" | "attribute"))
                    .map(|f| self.text(f))
                    .unwrap_or_default();
                (f, "assigned_call")
            }
            (Lang::Rust, "call_expression") => {
                let f = rhs.child_by_field_name("function");
                match f {
                    Some(f) if f.kind() == "scoped_identifier" => (
                        self.field_text(f, "path").unwrap_or_default(),
                        "assigned_call",
                    ),
                    _ => return,
                }
            }
            (Lang::Rust, "struct_expression") => (
                self.field_text(rhs, "name").unwrap_or_default(),
                "assigned_new",
            ),
            (Lang::Go, "composite_literal") => (
                self.field_text(rhs, "type").unwrap_or_default(),
                "assigned_new",
            ),
            (Lang::Go, "unary_expression") => match rhs.child_by_field_name("operand") {
                Some(o) if o.kind() == "composite_literal" => (
                    self.field_text(o, "type").unwrap_or_default(),
                    "assigned_new",
                ),
                _ => return,
            },
            (_, "identifier" | "variable_name") => {
                let name = self.text(rhs).trim_start_matches('$').to_string();
                match self.ctor_param_type(&name) {
                    Some(t) => (t, "constructor_param"),
                    None => return,
                }
            }
            _ => return,
        };
        let ty = simple_type_name(&ty);
        if ty.is_empty() {
            return;
        }
        if let Some(field) = target_field {
            self.add_field(&field, &ty, how, at);
        } else if let Some(var) = target_var {
            if how == "constructor_param" {
                return;
            }
            self.facts.bindings.push(BindingFact {
                name: var,
                type_name: ty,
                how: if how == "assigned_new" { "new" } else { "call" }.into(),
                line: at,
                top_level: self.function_depth == 0,
            });
        }
    }

    fn php(&mut self, n: Node<'_>) {
        match n.kind() {
            "namespace_definition" => {
                self.facts.namespace = self.field_text(n, "name");
            }
            "namespace_use_clause" => {
                let target = self
                    .named_children(n)
                    .into_iter()
                    .find(|c| matches!(c.kind(), "qualified_name" | "name"))
                    .map(|c| self.text(c))
                    .unwrap_or_default();
                let target = target.trim_start_matches('\\').to_string();
                let member = target.rsplit('\\').next().unwrap_or_default().to_string();
                let alias = self
                    .field_text(n, "alias")
                    .unwrap_or_else(|| member.clone());
                if !member.is_empty() {
                    self.facts.imports.push(ImportFact {
                        alias,
                        member,
                        module: target,
                        kind: "symbol".into(),
                        line: line(n),
                    });
                }
            }
            "property_declaration" => {
                let ty = self.field_text(n, "type").unwrap_or_default();
                for el in self.named_children(n) {
                    if el.kind() == "property_element" {
                        let name = self
                            .field_text(el, "name")
                            .unwrap_or_default()
                            .trim_start_matches('$')
                            .to_string();
                        self.add_field(&name, &ty, "declared", line(n));
                    }
                }
            }
            "assignment_expression" => {
                let (Some(left), Some(right)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) else {
                    return;
                };
                match left.kind() {
                    "member_access_expression"
                        if left
                            .child_by_field_name("object")
                            .is_some_and(|o| self.text(o) == "$this") =>
                    {
                        let field = self.field_text(left, "name");
                        self.assignment(field, None, right, line(n));
                    }
                    "variable_name" => {
                        let var = self.text(left).trim_start_matches('$').to_string();
                        self.assignment(None, Some(var), right, line(n));
                    }
                    _ => {}
                }
            }
            "member_call_expression" | "nullsafe_member_call_expression" => {
                let name_node = n.child_by_field_name("name");
                let dynamic = name_node.is_none_or(|x| x.kind() != "name");
                let name = name_node.map(|x| self.text(x)).unwrap_or_default();
                let receiver = if dynamic {
                    Receiver::Dynamic
                } else {
                    match n.child_by_field_name("object") {
                        Some(o) if self.text(o) == "$this" => Receiver::SelfRef,
                        Some(o)
                            if matches!(
                                o.kind(),
                                "member_access_expression" | "nullsafe_member_access_expression"
                            ) && o
                                .child_by_field_name("object")
                                .is_some_and(|x| self.text(x) == "$this") =>
                        {
                            match o.child_by_field_name("name") {
                                Some(f) if f.kind() == "name" => Receiver::SelfField(self.text(f)),
                                _ => Receiver::Dynamic,
                            }
                        }
                        Some(o) if o.kind() == "variable_name" => {
                            Receiver::Name(self.text(o).trim_start_matches('$').to_string())
                        }
                        Some(o)
                            if matches!(
                                o.kind(),
                                "member_call_expression"
                                    | "scoped_call_expression"
                                    | "function_call_expression"
                                    | "nullsafe_member_call_expression"
                            ) =>
                        {
                            Receiver::Chain
                        }
                        _ => Receiver::Chain,
                    }
                };
                self.push_call(receiver, if dynamic { "<dynamic>".into() } else { name }, n);
            }
            "scoped_call_expression" => {
                let scope = self.field_text(n, "scope").unwrap_or_default();
                let name_node = n.child_by_field_name("name");
                if name_node.is_none_or(|x| x.kind() != "name") {
                    self.push_call(Receiver::Dynamic, "<dynamic>".into(), n);
                    return;
                }
                let name = name_node.map(|x| self.text(x)).unwrap_or_default();
                let receiver = match scope.as_str() {
                    "self" | "static" => Receiver::SelfRef,
                    s if s.starts_with('$') => Receiver::Dynamic,
                    s => Receiver::Type(simple_type_name(s)),
                };
                self.push_call(receiver, name, n);
            }
            "function_call_expression" => match n.child_by_field_name("function") {
                Some(f) if matches!(f.kind(), "name" | "qualified_name") => {
                    let name = simple_type_name(&self.text(f));
                    self.push_call(Receiver::None, name, n);
                }
                _ => self.push_call(Receiver::Dynamic, "<dynamic>".into(), n),
            },
            "object_creation_expression" => {
                if let Some(c) = n
                    .named_child(0)
                    .filter(|c| matches!(c.kind(), "name" | "qualified_name"))
                {
                    let ty = simple_type_name(&self.text(c));
                    self.push_call(Receiver::New(ty), "__construct".into(), n);
                }
            }
            _ => {}
        }
    }

    fn js(&mut self, n: Node<'_>) {
        match n.kind() {
            "import_statement" => {
                let module = n
                    .child_by_field_name("source")
                    .map(|s| self.text(s).trim_matches(['"', '\'', '`']).to_string())
                    .unwrap_or_default();
                let mut stack = vec![n];
                while let Some(x) = stack.pop() {
                    match x.kind() {
                        "import_specifier" => {
                            let member = self.field_text(x, "name").unwrap_or_default();
                            let alias = self
                                .field_text(x, "alias")
                                .unwrap_or_else(|| member.clone());
                            self.facts.imports.push(ImportFact {
                                alias,
                                member,
                                module: module.clone(),
                                kind: "symbol".into(),
                                line: line(x),
                            });
                        }
                        "namespace_import" => {
                            if let Some(id) = x.named_child(0) {
                                self.facts.imports.push(ImportFact {
                                    alias: self.text(id),
                                    member: String::new(),
                                    module: module.clone(),
                                    kind: "module".into(),
                                    line: line(x),
                                });
                            }
                        }
                        "identifier" if x.parent().is_some_and(|p| p.kind() == "import_clause") => {
                            self.facts.imports.push(ImportFact {
                                alias: self.text(x),
                                member: "default".into(),
                                module: module.clone(),
                                kind: "symbol".into(),
                                line: line(x),
                            });
                        }
                        _ => {
                            let mut c = x.walk();
                            stack.extend(x.named_children(&mut c));
                        }
                    }
                }
            }
            "public_field_definition" | "field_definition" => {
                let name = self.field_text(n, "name").unwrap_or_default();
                if let Some(ty) = self.field_text(n, "type") {
                    self.add_field(&name, ty.trim_start_matches(':'), "declared", line(n));
                }
                if let Some(v) = n.child_by_field_name("value") {
                    self.assignment(Some(name), None, v, line(n));
                }
            }
            "variable_declarator" => {
                let (Some(name), Some(value)) = (
                    n.child_by_field_name("name"),
                    n.child_by_field_name("value"),
                ) else {
                    return;
                };
                if name.kind() != "identifier" {
                    return;
                }
                let var = self.text(name);
                // `const svc = require("./svc")` is a module import.
                if value.kind() == "call_expression"
                    && value
                        .child_by_field_name("function")
                        .is_some_and(|f| self.text(f) == "require")
                {
                    let module = value
                        .child_by_field_name("arguments")
                        .and_then(|a| a.named_child(0))
                        .map(|s| self.text(s).trim_matches(['"', '\'', '`']).to_string())
                        .unwrap_or_default();
                    self.facts.imports.push(ImportFact {
                        alias: var,
                        member: String::new(),
                        module,
                        kind: "module".into(),
                        line: line(n),
                    });
                    return;
                }
                self.assignment(None, Some(var), value, line(n));
            }
            "assignment_expression" => {
                let (Some(left), Some(right)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) else {
                    return;
                };
                if left.kind() == "member_expression"
                    && left
                        .child_by_field_name("object")
                        .is_some_and(|o| o.kind() == "this")
                {
                    let field = self.field_text(left, "property");
                    self.assignment(field, None, right, line(n));
                }
            }
            "call_expression" => {
                let Some(f) = n.child_by_field_name("function") else {
                    return;
                };
                match f.kind() {
                    "identifier" => {
                        let name = self.text(f);
                        if name != "require" {
                            self.push_call(Receiver::None, name, n);
                        }
                    }
                    "member_expression" => {
                        let property = f.child_by_field_name("property");
                        if property.is_none_or(|p| p.kind() != "property_identifier") {
                            self.push_call(Receiver::Dynamic, "<dynamic>".into(), n);
                            return;
                        }
                        let name = property.map(|p| self.text(p)).unwrap_or_default();
                        let receiver = match f.child_by_field_name("object") {
                            Some(o) if o.kind() == "this" => Receiver::SelfRef,
                            Some(o)
                                if o.kind() == "member_expression"
                                    && o.child_by_field_name("object")
                                        .is_some_and(|x| x.kind() == "this") =>
                            {
                                Receiver::SelfField(
                                    self.field_text(o, "property").unwrap_or_default(),
                                )
                            }
                            Some(o) if o.kind() == "identifier" => Receiver::Name(self.text(o)),
                            _ => Receiver::Chain,
                        };
                        self.push_call(receiver, name, n);
                    }
                    _ => self.push_call(Receiver::Dynamic, "<dynamic>".into(), n),
                }
            }
            "new_expression" => {
                if let Some(c) = n
                    .child_by_field_name("constructor")
                    .filter(|c| c.kind() == "identifier")
                {
                    let ty = self.text(c);
                    self.push_call(Receiver::New(ty), "constructor".into(), n);
                }
            }
            _ => {}
        }
    }

    fn python(&mut self, n: Node<'_>) {
        match n.kind() {
            "import_from_statement" => {
                let module = self.field_text(n, "module_name").unwrap_or_default();
                let mut c = n.walk();
                let names: Vec<_> = n.children_by_field_name("name", &mut c).collect();
                for x in names {
                    let (member, alias) = if x.kind() == "aliased_import" {
                        (
                            self.field_text(x, "name").unwrap_or_default(),
                            self.field_text(x, "alias").unwrap_or_default(),
                        )
                    } else {
                        let t = self.text(x);
                        (t.clone(), t)
                    };
                    self.facts.imports.push(ImportFact {
                        alias,
                        member,
                        module: module.clone(),
                        kind: "symbol".into(),
                        line: line(n),
                    });
                }
            }
            "import_statement" => {
                let mut c = n.walk();
                let names: Vec<_> = n.children_by_field_name("name", &mut c).collect();
                for x in names {
                    let (module, alias) = if x.kind() == "aliased_import" {
                        (
                            self.field_text(x, "name").unwrap_or_default(),
                            self.field_text(x, "alias").unwrap_or_default(),
                        )
                    } else {
                        let t = self.text(x);
                        (t.clone(), t)
                    };
                    self.facts.imports.push(ImportFact {
                        alias,
                        member: String::new(),
                        module,
                        kind: "module".into(),
                        line: line(n),
                    });
                }
            }
            "assignment" => {
                let (Some(left), Some(right)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) else {
                    return;
                };
                match left.kind() {
                    "attribute"
                        if left
                            .child_by_field_name("object")
                            .is_some_and(|o| self.text(o) == "self") =>
                    {
                        let field = self.field_text(left, "attribute");
                        if let (Some(f), Some(t)) = (&field, self.field_text(n, "type")) {
                            self.add_field(f, &t, "declared", line(n));
                        }
                        self.assignment(field, None, right, line(n));
                    }
                    "identifier" => {
                        let var = self.text(left);
                        self.assignment(None, Some(var), right, line(n));
                    }
                    _ => {}
                }
            }
            "call" => {
                let Some(f) = n.child_by_field_name("function") else {
                    return;
                };
                match f.kind() {
                    "identifier" => {
                        let name = self.text(f);
                        if matches!(name.as_str(), "getattr" | "eval" | "exec") {
                            self.push_call(Receiver::Dynamic, name, n);
                        } else {
                            self.push_call(Receiver::None, name, n);
                        }
                    }
                    "attribute" => {
                        let name = self.field_text(f, "attribute").unwrap_or_default();
                        let receiver = match f.child_by_field_name("object") {
                            Some(o) if self.text(o) == "self" => Receiver::SelfRef,
                            Some(o)
                                if o.kind() == "attribute"
                                    && o.child_by_field_name("object")
                                        .is_some_and(|x| self.text(x) == "self") =>
                            {
                                Receiver::SelfField(
                                    self.field_text(o, "attribute").unwrap_or_default(),
                                )
                            }
                            Some(o) if o.kind() == "identifier" => Receiver::Name(self.text(o)),
                            Some(o) if o.kind() == "attribute" => {
                                // `pkg.mod.func()` — keep the dotted module path.
                                let t = self.text(o);
                                if t.chars()
                                    .all(|c| c.is_alphanumeric() || c == '_' || c == '.')
                                {
                                    Receiver::Name(t)
                                } else {
                                    Receiver::Dynamic
                                }
                            }
                            _ => Receiver::Chain,
                        };
                        self.push_call(receiver, name, n);
                    }
                    _ => self.push_call(Receiver::Dynamic, "<dynamic>".into(), n),
                }
            }
            _ => {}
        }
    }

    fn go(&mut self, n: Node<'_>) {
        match n.kind() {
            "package_clause" => {
                self.facts.namespace = n.named_child(0).map(|c| self.text(c));
            }
            "import_spec" => {
                let module = self
                    .field_text(n, "path")
                    .unwrap_or_default()
                    .trim_matches('"')
                    .to_string();
                let alias = self
                    .field_text(n, "name")
                    .unwrap_or_else(|| module.rsplit('/').next().unwrap_or_default().to_string());
                self.facts.imports.push(ImportFact {
                    alias,
                    member: String::new(),
                    module,
                    kind: "module".into(),
                    line: line(n),
                });
            }
            "short_var_declaration" | "assignment_statement" => {
                let (Some(left), Some(right)) = (
                    n.child_by_field_name("left"),
                    n.child_by_field_name("right"),
                ) else {
                    return;
                };
                if let (Some(l), Some(r)) = (left.named_child(0), right.named_child(0)) {
                    if l.kind() == "identifier" {
                        let var = self.text(l);
                        self.assignment(None, Some(var), r, line(n));
                    }
                }
            }
            "call_expression" => {
                let Some(f) = n.child_by_field_name("function") else {
                    return;
                };
                match f.kind() {
                    "identifier" => {
                        let name = self.text(f);
                        self.push_call(Receiver::None, name, n);
                    }
                    "selector_expression" => {
                        let name = self.field_text(f, "field").unwrap_or_default();
                        let recv = self.go_receiver.clone();
                        let receiver = match f.child_by_field_name("operand") {
                            Some(o) if o.kind() == "identifier" && Some(self.text(o)) == recv => {
                                Receiver::SelfRef
                            }
                            Some(o)
                                if o.kind() == "selector_expression"
                                    && o.child_by_field_name("operand")
                                        .is_some_and(|x| Some(self.text(x)) == recv) =>
                            {
                                Receiver::SelfField(self.field_text(o, "field").unwrap_or_default())
                            }
                            Some(o) if o.kind() == "identifier" => Receiver::Name(self.text(o)),
                            _ => Receiver::Chain,
                        };
                        self.push_call(receiver, name, n);
                    }
                    _ => self.push_call(Receiver::Dynamic, "<dynamic>".into(), n),
                }
            }
            _ => {}
        }
    }

    fn rust(&mut self, n: Node<'_>) {
        match n.kind() {
            "use_declaration" => {
                if let Some(arg) = n.child_by_field_name("argument") {
                    let (path, alias) = if arg.kind() == "use_as_clause" {
                        (
                            self.field_text(arg, "path").unwrap_or_default(),
                            self.field_text(arg, "alias"),
                        )
                    } else {
                        (self.text(arg), None)
                    };
                    if !path.contains('{') && !path.ends_with('*') {
                        let member = path.rsplit("::").next().unwrap_or_default().to_string();
                        self.facts.imports.push(ImportFact {
                            alias: alias.unwrap_or_else(|| member.clone()),
                            member,
                            module: path,
                            kind: "symbol".into(),
                            line: line(n),
                        });
                    }
                }
            }
            "let_declaration" => {
                let (Some(p), Some(v)) = (
                    n.child_by_field_name("pattern"),
                    n.child_by_field_name("value"),
                ) else {
                    return;
                };
                if p.kind() == "identifier" {
                    let var = self.text(p);
                    self.assignment(None, Some(var), v, line(n));
                }
            }
            "call_expression" => {
                let Some(f) = n.child_by_field_name("function") else {
                    return;
                };
                match f.kind() {
                    "identifier" => {
                        let name = self.text(f);
                        self.push_call(Receiver::None, name, n);
                    }
                    "scoped_identifier" => {
                        let name = self.field_text(f, "name").unwrap_or_default();
                        let path = self.field_text(f, "path").unwrap_or_default();
                        let receiver = if path == "Self" {
                            Receiver::SelfRef
                        } else {
                            Receiver::Type(simple_type_name(&path))
                        };
                        self.push_call(receiver, name, n);
                    }
                    "field_expression" => {
                        let name = self.field_text(f, "field").unwrap_or_default();
                        let receiver = match f.child_by_field_name("value") {
                            Some(o) if o.kind() == "self" => Receiver::SelfRef,
                            Some(o)
                                if o.kind() == "field_expression"
                                    && o.child_by_field_name("value")
                                        .is_some_and(|x| x.kind() == "self") =>
                            {
                                Receiver::SelfField(self.field_text(o, "field").unwrap_or_default())
                            }
                            Some(o) if o.kind() == "identifier" => Receiver::Name(self.text(o)),
                            _ => Receiver::Chain,
                        };
                        self.push_call(receiver, name, n);
                    }
                    _ => self.push_call(Receiver::Dynamic, "<dynamic>".into(), n),
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn calls(f: &FileFacts) -> Vec<(Receiver, String)> {
        f.calls
            .iter()
            .map(|c| (c.receiver.clone(), c.name.clone()))
            .collect()
    }

    #[test]
    fn php_facts_capture_promoted_fields_imports_and_receivers() {
        let src = r#"<?php
namespace App\Services;
use App\Repositories\WalletRepository as Wallets;
use App\Contracts\PaymentGateway;
class CashbackService extends Base implements Claims {
    private PaymentGateway $gateway;
    public function __construct(private Wallets $wallets, Ledger $ledger) { $this->ledger = $ledger; $this->audit = app(AuditLog::class); }
    public function claim($x) {
        $this->wallets->credit($x);
        $this->check();
        Money::of(1);
        helper();
        $r = new Receipt();
        $r->send();
        $handler->$method();
        DB::table('w')->where('a', 1)->increment('b');
    }
}"#;
        let f = extract_facts("PHP", src).unwrap();
        assert_eq!(f.namespace.as_deref(), Some("App\\Services"));
        assert!(f.imports.iter().any(|i| i.alias == "Wallets"
            && i.member == "WalletRepository"
            && i.module == "App\\Repositories\\WalletRepository"));
        let t = &f.types[0];
        assert_eq!(
            (t.name.as_str(), t.extends.clone(), t.implements.clone()),
            (
                "CashbackService",
                vec!["Base".to_string()],
                vec!["Claims".to_string()]
            )
        );
        let field = |n: &str| {
            t.fields
                .iter()
                .find(|x| x.name == n)
                .map(|x| (x.type_name.clone(), x.how.clone()))
        };
        assert_eq!(
            field("wallets"),
            Some(("Wallets".into(), "promoted".into()))
        );
        assert_eq!(
            field("gateway"),
            Some(("PaymentGateway".into(), "declared".into()))
        );
        assert_eq!(
            field("ledger"),
            Some(("Ledger".into(), "constructor_param".into()))
        );
        assert_eq!(
            field("audit"),
            Some(("AuditLog".into(), "container".into()))
        );
        let c = calls(&f);
        assert!(c.contains(&(Receiver::SelfField("wallets".into()), "credit".into())));
        assert!(c.contains(&(Receiver::SelfRef, "check".into())));
        assert!(c.contains(&(Receiver::Type("Money".into()), "of".into())));
        assert!(c.contains(&(Receiver::None, "helper".into())));
        assert!(c.contains(&(Receiver::Name("r".into()), "send".into())));
        assert!(c.contains(&(Receiver::Dynamic, "<dynamic>".into())));
        assert!(c.contains(&(Receiver::Chain, "increment".into())));
        assert!(f
            .bindings
            .iter()
            .any(|b| b.name == "r" && b.type_name == "Receipt" && !b.top_level));
    }

    #[test]
    fn typescript_python_go_rust_receivers() {
        let ts = extract_facts(
            "TypeScript",
            "import { A as B } from './a';\nimport * as svc from './s';\nconst repo = require('./repo');\nclass X { constructor(private readonly wallets: WalletRepo, plain: Other) { this.other = new Other(); }\n go() { this.wallets.credit(1); svc.run(); B(); repo.save(); obj[k](); } }",
        )
        .unwrap();
        assert!(ts
            .imports
            .iter()
            .any(|i| i.alias == "B" && i.member == "A" && i.module == "./a"));
        assert!(ts
            .imports
            .iter()
            .any(|i| i.alias == "svc" && i.kind == "module"));
        assert!(ts
            .imports
            .iter()
            .any(|i| i.alias == "repo" && i.kind == "module" && i.module == "./repo"));
        assert!(ts.types[0]
            .fields
            .iter()
            .any(|f| f.name == "wallets" && f.type_name == "WalletRepo"));
        assert!(ts.types[0]
            .fields
            .iter()
            .any(|f| f.name == "other" && f.how == "assigned_new"));
        let c = calls(&ts);
        assert!(c.contains(&(Receiver::SelfField("wallets".into()), "credit".into())));
        assert!(c.contains(&(Receiver::Name("svc".into()), "run".into())));
        assert!(c.contains(&(Receiver::Dynamic, "<dynamic>".into())));

        let py = extract_facts(
            "Python",
            "from repos.wallet import WalletRepository as W\nimport services.x as sx\nclass S(Base):\n    def __init__(self, store, pay: PayRepo):\n        self.wallets = W(store)\n        self.pay = pay\n    def go(self):\n        self.wallets.credit(1)\n        sx.run()\n        getattr(self, 'x')()\ncontroller = S(None, None)\n",
        )
        .unwrap();
        assert!(py.imports.iter().any(|i| i.alias == "W"
            && i.member == "WalletRepository"
            && i.module == "repos.wallet"));
        assert!(py
            .imports
            .iter()
            .any(|i| i.alias == "sx" && i.module == "services.x"));
        let fields = &py.types[0].fields;
        assert!(fields
            .iter()
            .any(|f| f.name == "wallets" && f.type_name == "W"));
        assert!(fields
            .iter()
            .any(|f| f.name == "pay" && f.type_name == "PayRepo"));
        assert!(py
            .bindings
            .iter()
            .any(|b| b.name == "controller" && b.type_name == "S" && b.top_level));
        assert!(calls(&py).contains(&(Receiver::SelfField("wallets".into()), "credit".into())));

        let go = extract_facts(
            "Go",
            "package s\nimport (\n r \"app/repo\"\n)\ntype S struct { wallets *r.WalletRepo }\nfunc (s *S) Go() { s.wallets.Credit(1); r.Check(); s.audit(); helper() }\n",
        )
        .unwrap();
        assert_eq!(go.methods[0].owner, "S");
        assert!(go.types[0]
            .fields
            .iter()
            .any(|f| f.name == "wallets" && f.type_name == "WalletRepo"));
        let c = calls(&go);
        assert!(c.contains(&(Receiver::SelfField("wallets".into()), "Credit".into())));
        assert!(c.contains(&(Receiver::Name("r".into()), "Check".into())));
        assert!(c.contains(&(Receiver::SelfRef, "audit".into())));

        let rs = extract_facts(
            "Rust",
            "use crate::repo::WalletRepo;\nstruct S { wallets: WalletRepo }\nimpl S { fn go(&self) { self.wallets.credit(1); WalletRepo::new(); Self::x(); } }\n",
        )
        .unwrap();
        assert_eq!(rs.methods[0].owner, "S");
        let c = calls(&rs);
        assert!(c.contains(&(Receiver::SelfField("wallets".into()), "credit".into())));
        assert!(c.contains(&(Receiver::Type("WalletRepo".into()), "new".into())));
        assert!(c.contains(&(Receiver::SelfRef, "x".into())));
    }

    #[test]
    fn malformed_source_still_yields_bounded_facts() {
        let f = extract_facts("PHP", "<?php class { function ( $this->a->b( ").unwrap();
        assert!(f.calls.len() < 10);
        assert!(extract_facts("Cobol", "x").is_err());
    }
}
