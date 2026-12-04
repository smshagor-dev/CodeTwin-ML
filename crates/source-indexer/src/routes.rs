use std::collections::BTreeMap;

use tree_sitter::Node;

use crate::{IndexedHandlerInput, IndexedRoute, IndexedRouteMount, IndexedRouteParameter};

const HTTP_METHODS: &[&str] = &["get", "post", "put", "patch", "delete", "options", "head"];

pub fn extract_routes(
    language: &str,
    relative_path: &str,
    source: &str,
    root: Node<'_>,
) -> (
    Vec<IndexedRoute>,
    Vec<IndexedRouteMount>,
    Vec<IndexedHandlerInput>,
) {
    let (mut routes, mut mounts, mut handler_inputs) = match language {
        "JavaScript" | "TypeScript" | "TypeScript TSX" => {
            let (mut routes, mounts) = extract_express_routes(source, root);
            routes.extend(extract_nextjs_app_routes(relative_path, source, root));
            routes.extend(extract_nestjs_routes(source, root));
            let mut handler_inputs = javascript_handler_inputs(source, root);
            handler_inputs.extend(nextjs_handler_inputs(relative_path, source, root));
            (routes, mounts, handler_inputs)
        }
        "Java" => {
            let (routes, handler_inputs) = extract_spring_routes(source, root);
            (routes, Vec::new(), handler_inputs)
        }
        "C#" => {
            let (routes, handler_inputs) = extract_aspnet_routes(source, root);
            (routes, Vec::new(), handler_inputs)
        }
        "Ruby" => {
            let (routes, handler_inputs) = extract_rails_routes(source, root);
            (routes, Vec::new(), handler_inputs)
        }
        "Python" => {
            let (mut routes, mut mounts) = extract_fastapi_routes(source, root);
            // `@app.get(...)` is valid in both FastAPI and Flask 2+. Routers bound to
            // `Flask(...)`/`Blueprint(...)` belong to the Flask extractor, which also
            // captures their request inputs.
            let (flask_routers, _) = flask_router_prefixes(source, root);
            routes.retain(|route| !flask_routers.contains_key(&route.router_name));
            let (flask_routes, flask_mounts, flask_inputs) = extract_flask_routes(source, root);
            let (django_routes, django_inputs) = extract_django_routes(source, root);
            routes.extend(flask_routes);
            mounts.extend(flask_mounts);
            routes.extend(django_routes);
            let mut handler_inputs = flask_inputs;
            handler_inputs.extend(django_inputs);
            (routes, mounts, handler_inputs)
        }
        "PHP" => {
            let (routes, mounts, handler_inputs) = extract_laravel_routes(source, root);
            (routes, mounts, handler_inputs)
        }
        "Go" => {
            let (routes, mounts, handler_inputs) = extract_go_routes(source, root);
            (routes, mounts, handler_inputs)
        }
        "Rust" => {
            let (routes, handler_inputs) = extract_rust_routes(source, root);
            (routes, Vec::new(), handler_inputs)
        }
        _ => (Vec::new(), Vec::new(), Vec::new()),
    };
    routes.sort_by(|left, right| {
        (
            &left.path_template,
            &left.http_method,
            left.start_line,
            &left.router_name,
        )
            .cmp(&(
                &right.path_template,
                &right.http_method,
                right.start_line,
                &right.router_name,
            ))
    });
    routes.dedup_by(|left, right| {
        left.path_template == right.path_template
            && left.http_method == right.http_method
            && left.start_line == right.start_line
            && left.router_name == right.router_name
    });
    mounts.sort_by(|left, right| {
        (
            &left.parent_router,
            &left.prefix,
            &left.mounted_binding,
            left.start_line,
        )
            .cmp(&(
                &right.parent_router,
                &right.prefix,
                &right.mounted_binding,
                right.start_line,
            ))
    });
    mounts.dedup_by(|left, right| {
        left.framework == right.framework
            && left.parent_router == right.parent_router
            && left.mounted_binding == right.mounted_binding
            && left.prefix == right.prefix
            && left.start_line == right.start_line
    });
    handler_inputs.sort_by(|left, right| {
        (&left.handler_name, left.start_line, left.end_line).cmp(&(
            &right.handler_name,
            right.start_line,
            right.end_line,
        ))
    });
    let mut merged_handler_inputs: Vec<IndexedHandlerInput> = Vec::new();
    for mut input in handler_inputs {
        normalize_parameters(&mut input.parameters);
        if let Some(last) = merged_handler_inputs.last_mut() {
            if last.handler_name == input.handler_name
                && last.start_line == input.start_line
                && last.end_line == input.end_line
            {
                last.parameters.extend(input.parameters);
                normalize_parameters(&mut last.parameters);
                continue;
            }
        }
        merged_handler_inputs.push(input);
    }
    (routes, mounts, merged_handler_inputs)
}

fn extract_nextjs_app_routes(
    relative_path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<IndexedRoute> {
    let Some(path_template) = nextjs_app_route_path(relative_path) else {
        return Vec::new();
    };
    let handlers = javascript_handlers(source, root);
    let mut routes = Vec::new();
    walk(root, &mut |node| {
        if node.kind() != "export_statement" {
            return;
        }
        let Some(value) = text(source, node) else {
            return;
        };
        let exported = nextjs_exported_http_handlers(value);
        if exported.is_empty() {
            return;
        }
        let start = node.start_position();
        let end = node.end_position();
        for (method, local_handler) in exported {
            let mut parameters = path_parameters(&path_template);
            if let Some(handler) = handlers.get(&local_handler).copied() {
                parameters.extend(nextjs_handler_parameters(source, handler));
            }
            normalize_parameters(&mut parameters);
            let request_content_type = if parameters.iter().any(|value| value.location == "json") {
                Some("application/json".to_string())
            } else if parameters.iter().any(|value| value.location == "form") {
                Some("application/x-www-form-urlencoded".to_string())
            } else {
                None
            };
            routes.push(IndexedRoute {
                framework: "nextjs".to_string(),
                router_name: "app_router".to_string(),
                router_prefix: String::new(),
                http_method: method,
                path_template: path_template.clone(),
                handler_name: Some(local_handler),
                parameters,
                request_content_type,
                start_line: start.row + 1,
                end_line: end.row + 1,
            });
        }
    });
    routes
}
fn nextjs_app_route_path(relative_path: &str) -> Option<String> {
    let normalized = relative_path.replace('\\', "/");
    let app_tail = normalized
        .strip_prefix("app/")
        .or_else(|| normalized.strip_prefix("src/app/"))?;
    let mut parts: Vec<&str> = app_tail.split('/').collect();
    let filename = parts.pop()?;
    let route_file = matches!(
        filename,
        "route.ts" | "route.tsx" | "route.js" | "route.jsx" | "route.mjs" | "route.cjs"
    );
    if !route_file {
        return None;
    }

    let mut segments = Vec::new();
    for segment in parts {
        if segment.starts_with('(') && segment.ends_with(')') {
            continue;
        }
        if segment.starts_with('@') {
            continue;
        }
        if let Some(name) = segment
            .strip_prefix("[[...")
            .and_then(|value| value.strip_suffix("]]"))
        {
            let name = name.trim();
            if !is_identifier(name) {
                return None;
            }
            segments.push(format!("{{{name}}}"));
            continue;
        }
        if let Some(name) = segment
            .strip_prefix("[...")
            .and_then(|value| value.strip_suffix(']'))
        {
            let name = name.trim();
            if !is_identifier(name) {
                return None;
            }
            segments.push(format!("{{{name}}}"));
            continue;
        }
        if segment.starts_with('[') && segment.ends_with(']') && segment.len() > 2 {
            let name = segment[1..segment.len() - 1].trim();
            if !is_identifier(name) {
                return None;
            }
            segments.push(format!("{{{name}}}"));
            continue;
        }
        if segment.is_empty() || segment == "." || segment == ".." {
            return None;
        }
        segments.push(segment.to_string());
    }

    Some(if segments.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segments.join("/"))
    })
}

fn nextjs_exported_http_handlers(value: &str) -> Vec<(String, String)> {
    const METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"];
    let normalized = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut output = Vec::new();

    for method in METHODS {
        let function = format!("export function {method}(");
        let spaced_function = format!("export function {method} (");
        let async_function = format!("export async function {method}(");
        let spaced_async_function = format!("export async function {method} (");
        let const_handler = format!("export const {method} =");
        let let_handler = format!("export let {method} =");
        let var_handler = format!("export var {method} =");
        if normalized.contains(&function)
            || normalized.contains(&spaced_function)
            || normalized.contains(&async_function)
            || normalized.contains(&spaced_async_function)
            || normalized.contains(&const_handler)
            || normalized.contains(&let_handler)
            || normalized.contains(&var_handler)
        {
            output.push((method.to_string(), method.to_string()));
        }
    }

    if normalized.starts_with("export {") {
        if let Some(open) = normalized.find('{') {
            if let Some(relative_close) = normalized[open + 1..].find('}') {
                let body = &normalized[open + 1..open + 1 + relative_close];
                for item in body.split(',') {
                    let item = item.trim();
                    if item.is_empty() {
                        continue;
                    }
                    let (local, exported) = item
                        .rsplit_once(" as ")
                        .map(|(local, exported)| (local.trim(), exported.trim()))
                        .unwrap_or((item, item));
                    if !is_identifier(local) {
                        continue;
                    }
                    for method in METHODS {
                        if exported == method {
                            output.push((method.to_string(), local.to_string()));
                        }
                    }
                }
            }
        }
    }

    output.sort();
    output.dedup();
    output
}

fn nextjs_handler_inputs(
    relative_path: &str,
    source: &str,
    root: Node<'_>,
) -> Vec<IndexedHandlerInput> {
    if nextjs_app_route_path(relative_path).is_none() {
        return Vec::new();
    }
    let handlers = javascript_handlers(source, root);
    let mut names = Vec::new();
    walk(root, &mut |node| {
        if node.kind() != "export_statement" {
            return;
        }
        let Some(value) = text(source, node) else {
            return;
        };
        for (_, local) in nextjs_exported_http_handlers(value) {
            names.push(local);
        }
    });
    names.sort();
    names.dedup();

    let mut output = Vec::new();
    for name in names {
        let Some(handler) = handlers.get(&name).copied() else {
            continue;
        };
        let mut parameters = nextjs_handler_parameters(source, handler);
        normalize_parameters(&mut parameters);
        if parameters.is_empty() {
            continue;
        }
        let start = handler.start_position();
        let end = handler.end_position();
        output.push(IndexedHandlerInput {
            handler_name: name,
            parameters,
            start_line: start.row + 1,
            end_line: end.row + 1,
        });
    }
    output
}

fn nextjs_handler_parameters(source: &str, handler: Node<'_>) -> Vec<IndexedRouteParameter> {
    let mut parameters = express_handler_parameters(source, handler);
    let Some(function_text) = text(source, handler) else {
        return parameters;
    };
    let type_models = typescript_object_models(source, handler);
    if source.contains("next/headers") {
        parameters.extend(nextjs_server_context_parameters(
            source,
            handler,
            function_text,
        ));
    }
    let Some(request_name) = request_parameter_name(source, handler) else {
        return parameters;
    };

    for method in ["get", "getAll", "has"] {
        let marker = format!("{request_name}.nextUrl.searchParams.{method}(");
        for name in marker_quoted_arguments(function_text, &marker) {
            if !name.is_empty() && name.len() <= 256 {
                parameters.push(route_parameter(&name, "query"));
            }
        }
    }
    let header_marker = format!("{request_name}.headers.get(");
    for name in marker_quoted_arguments(function_text, &header_marker) {
        if !name.is_empty() && name.len() <= 256 {
            parameters.push(route_parameter(&name, "header"));
        }
    }
    for method in ["get", "getAll", "has"] {
        let marker = format!("{request_name}.cookies.{method}(");
        for name in marker_quoted_arguments(function_text, &marker) {
            if !name.is_empty() && name.len() <= 256 {
                parameters.push(route_parameter(&name, "cookie"));
            }
        }
    }

    let mut json_variables = Vec::new();
    let mut form_variables = Vec::new();
    let mut query_variables = Vec::new();
    let mut header_variables = Vec::new();
    let mut cookie_variables = Vec::new();
    walk(handler, &mut |node| {
        if node.kind() != "variable_declarator" {
            return;
        }
        let Some(name_node) = node.child_by_field_name("name") else {
            return;
        };
        let Some(value_node) = node.child_by_field_name("value") else {
            return;
        };
        let Some(value) = text(source, value_node).map(str::trim) else {
            return;
        };
        let name_text = text(source, name_node).map(str::trim).unwrap_or("");

        let json_marker = format!("{request_name}.json(");
        if value.contains(&json_marker) {
            if name_node.kind() == "identifier" && is_identifier(name_text) {
                json_variables.push(name_text.to_string());
                if let Some(model) = typescript_declared_variable_model(source, node, name_text)
                    .or_else(|| typescript_direct_json_assertion_model(value, &request_name))
                {
                    if let Some(fields) = type_models.get(&model) {
                        for field in fields {
                            parameters.push(route_parameter(field, "json"));
                        }
                    }
                }
            } else {
                for field in javascript_object_pattern_fields(name_text) {
                    parameters.push(route_parameter(&field, "json"));
                }
            }
        }

        let form_marker = format!("{request_name}.formData(");
        if value.contains(&form_marker)
            && name_node.kind() == "identifier"
            && is_identifier(name_text)
        {
            form_variables.push(name_text.to_string());
        }
        if value == format!("{request_name}.nextUrl.searchParams")
            && name_node.kind() == "identifier"
            && is_identifier(name_text)
        {
            query_variables.push(name_text.to_string());
        }
        if value == format!("{request_name}.headers")
            && name_node.kind() == "identifier"
            && is_identifier(name_text)
        {
            header_variables.push(name_text.to_string());
        }
        if value == format!("{request_name}.cookies")
            && name_node.kind() == "identifier"
            && is_identifier(name_text)
        {
            cookie_variables.push(name_text.to_string());
        }
    });

    walk(handler, &mut |node| {
        if node.kind() == "member_expression" {
            let Some(value) = text(source, node).map(str::trim) else {
                return;
            };
            if let Some((object, property)) = value.split_once('.') {
                if !property.contains('.')
                    && json_variables
                        .iter()
                        .any(|candidate| candidate == object.trim())
                    && is_identifier(property.trim())
                {
                    parameters.push(route_parameter(property.trim(), "json"));
                }
            }
        }
        if node.kind() == "subscript_expression" {
            let Some(value) = text(source, node).map(str::trim) else {
                return;
            };
            for variable in &json_variables {
                let prefix = format!("{variable}[");
                if value.starts_with(&prefix) {
                    if let Some(name) = first_quoted_string(&value[prefix.len()..]) {
                        if !name.is_empty() && name.len() <= 256 {
                            parameters.push(route_parameter(&name, "json"));
                        }
                    }
                }
            }
        }
    });

    for variable in form_variables {
        for method in ["get", "getAll", "has"] {
            let marker = format!("{variable}.{method}(");
            for name in marker_quoted_arguments(function_text, &marker) {
                if !name.is_empty() && name.len() <= 256 {
                    parameters.push(route_parameter(&name, "form"));
                }
            }
        }
    }
    for variable in query_variables {
        for method in ["get", "getAll", "has"] {
            let marker = format!("{variable}.{method}(");
            for name in marker_quoted_arguments(function_text, &marker) {
                if !name.is_empty() && name.len() <= 256 {
                    parameters.push(route_parameter(&name, "query"));
                }
            }
        }
    }
    for variable in header_variables {
        let marker = format!("{variable}.get(");
        for name in marker_quoted_arguments(function_text, &marker) {
            if !name.is_empty() && name.len() <= 256 {
                parameters.push(route_parameter(&name, "header"));
            }
        }
    }
    for variable in cookie_variables {
        for method in ["get", "getAll", "has"] {
            let marker = format!("{variable}.{method}(");
            for name in marker_quoted_arguments(function_text, &marker) {
                if !name.is_empty() && name.len() <= 256 {
                    parameters.push(route_parameter(&name, "cookie"));
                }
            }
        }
    }
    parameters
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TypeScriptUtilityModel {
    Identity { source: String },
    Pick { source: String, keys: Vec<String> },
    Omit { source: String, keys: Vec<String> },
}

impl TypeScriptUtilityModel {
    fn source(&self) -> &str {
        match self {
            Self::Identity { source } | Self::Pick { source, .. } | Self::Omit { source, .. } => {
                source
            }
        }
    }

    fn apply(&self, fields: &[String]) -> Vec<String> {
        match self {
            Self::Identity { .. } => fields.to_vec(),
            Self::Pick { keys, .. } => fields
                .iter()
                .filter(|field| keys.iter().any(|key| key == *field))
                .cloned()
                .collect(),
            Self::Omit { keys, .. } => fields
                .iter()
                .filter(|field| !keys.iter().any(|key| key == *field))
                .cloned()
                .collect(),
        }
    }
}

fn typescript_object_models(source: &str, handler: Node<'_>) -> BTreeMap<String, Vec<String>> {
    let mut root = handler;
    while let Some(parent) = root.parent() {
        root = parent;
    }

    let mut own_fields = BTreeMap::<String, Vec<String>>::new();
    let mut parents = BTreeMap::<String, Vec<String>>::new();
    let mut utilities = BTreeMap::<String, TypeScriptUtilityModel>::new();
    let shadowed_utilities = typescript_shadowed_utility_names(source, root);

    walk(root, &mut |node| {
        if !matches!(
            node.kind(),
            "interface_declaration" | "type_alias_declaration"
        ) {
            return;
        }
        let Some(name) = node
            .child_by_field_name("name")
            .and_then(|value| text(source, value))
            .map(str::trim)
        else {
            return;
        };
        if !is_identifier(name) {
            return;
        }
        let Some(raw) = text(source, node).map(str::trim) else {
            return;
        };

        let mut utility = None;
        let parent_names = if node.kind() == "interface_declaration" {
            let Some(parent_names) = typescript_interface_parents(raw) else {
                return;
            };
            parent_names
        } else {
            let Some((_, type_value)) = raw.split_once('=') else {
                return;
            };
            let type_value = type_value.trim().trim_end_matches(';').trim();
            if let Some(parsed) = typescript_utility_model(type_value, &shadowed_utilities) {
                let source = parsed.source().to_string();
                utility = Some(parsed);
                vec![source]
            } else {
                let Some(parent_names) = typescript_type_alias_parents(type_value) else {
                    return;
                };
                parent_names
            }
        };

        let mut fields = Vec::new();
        walk(node, &mut |child| {
            if child.kind() != "property_signature"
                || !typescript_property_belongs_directly_to_model(child, node)
            {
                return;
            }
            let Some(name_node) = child.child_by_field_name("name") else {
                return;
            };
            let Some(raw_name) = text(source, name_node).map(str::trim) else {
                return;
            };
            let field = strip_quotes(raw_name).unwrap_or_else(|| raw_name.to_string());
            if !field.is_empty()
                && field.len() <= 256
                && (is_identifier(&field)
                    || raw_name.starts_with('"')
                    || raw_name.starts_with('\''))
            {
                fields.push(field);
            }
        });
        fields.sort();
        fields.dedup();
        fields.truncate(256);

        own_fields.insert(name.to_string(), fields);
        parents.insert(name.to_string(), parent_names);
        if let Some(utility) = utility {
            utilities.insert(name.to_string(), utility);
        }
    });

    let mut resolved = BTreeMap::<String, Vec<String>>::new();
    let names: Vec<String> = own_fields.keys().cloned().collect();
    for _ in 0..names.len().max(1) {
        let mut changed = false;
        for name in &names {
            if resolved.contains_key(name) {
                continue;
            }
            let parent_names = parents.get(name).cloned().unwrap_or_default();
            if !parent_names
                .iter()
                .all(|parent| resolved.contains_key(parent))
            {
                continue;
            }

            let mut fields = if let Some(utility) = utilities.get(name) {
                let Some(source_fields) = resolved.get(utility.source()) else {
                    continue;
                };
                utility.apply(source_fields)
            } else {
                let mut inherited = Vec::new();
                for parent in &parent_names {
                    if let Some(parent_fields) = resolved.get(parent) {
                        inherited.extend(parent_fields.iter().cloned());
                    }
                }
                inherited
            };

            if let Some(model_fields) = own_fields.get(name) {
                fields.extend(model_fields.iter().cloned());
            }
            fields.sort();
            fields.dedup();
            fields.truncate(256);
            if !fields.is_empty() {
                resolved.insert(name.clone(), fields);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    resolved
}

fn typescript_shadowed_utility_names(source: &str, root: Node<'_>) -> Vec<String> {
    const UTILITY_NAMES: &[&str] = &["Partial", "Required", "Readonly", "Pick", "Omit"];
    let mut shadowed = Vec::new();

    walk(root, &mut |node| {
        if !matches!(
            node.kind(),
            "interface_declaration" | "type_alias_declaration"
        ) {
            return;
        }
        let Some(name) = node
            .child_by_field_name("name")
            .and_then(|value| text(source, value))
            .map(str::trim)
        else {
            return;
        };
        if UTILITY_NAMES.contains(&name) {
            shadowed.push(name.to_string());
        }
    });

    for reference in crate::imports::extract_imports("TypeScript", source, root) {
        for binding in reference.bindings {
            if UTILITY_NAMES.contains(&binding.local_name.as_str()) {
                shadowed.push(binding.local_name);
            }
        }
    }

    shadowed.sort();
    shadowed.dedup();
    shadowed
}

fn typescript_utility_model(
    type_value: &str,
    shadowed_utilities: &[String],
) -> Option<TypeScriptUtilityModel> {
    let (utility, raw_arguments) = typescript_generic_application(type_value)?;
    if shadowed_utilities.iter().any(|name| name == utility) {
        return None;
    }
    let arguments = typescript_top_level_generic_arguments(raw_arguments)?;

    match utility {
        "Partial" | "Required" | "Readonly" if arguments.len() == 1 => {
            let source = arguments[0].trim();
            is_identifier(source).then(|| TypeScriptUtilityModel::Identity {
                source: source.to_string(),
            })
        }
        "Pick" | "Omit" if arguments.len() == 2 => {
            let source = arguments[0].trim();
            if !is_identifier(source) {
                return None;
            }
            let keys = typescript_literal_key_union(arguments[1])?;
            if utility == "Pick" {
                Some(TypeScriptUtilityModel::Pick {
                    source: source.to_string(),
                    keys,
                })
            } else {
                Some(TypeScriptUtilityModel::Omit {
                    source: source.to_string(),
                    keys,
                })
            }
        }
        _ => None,
    }
}

fn typescript_generic_application(value: &str) -> Option<(&str, &str)> {
    let value = value.trim();
    let open = value.find('<')?;
    let utility = value[..open].trim();
    if !is_identifier(utility) || !value.ends_with('>') {
        return None;
    }

    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (relative, character) in value[open..].char_indices() {
        if let Some(active_quote) = quote {
            if escaped {
                escaped = false;
                continue;
            }
            if character == '\\' {
                escaped = true;
                continue;
            }
            if character == active_quote {
                quote = None;
            }
            continue;
        }
        match character {
            '"' | '\'' | '`' => quote = Some(character),
            '<' => depth += 1,
            '>' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
                if depth == 0 && open + relative + character.len_utf8() != value.len() {
                    return None;
                }
            }
            _ => {}
        }
    }
    if depth != 0 || quote.is_some() {
        return None;
    }
    Some((utility, &value[open + 1..value.len() - 1]))
}

fn typescript_top_level_generic_arguments(value: &str) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut angles = 0usize;
    let mut braces = 0usize;
    let mut parentheses = 0usize;
    let mut brackets = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for (index, character) in value.char_indices() {
        if let Some(active_quote) = quote {
            if escaped {
                escaped = false;
                continue;
            }
            if character == '\\' {
                escaped = true;
                continue;
            }
            if character == active_quote {
                quote = None;
            }
            continue;
        }

        match character {
            '"' | '\'' | '`' => quote = Some(character),
            '<' => angles += 1,
            '>' => {
                if angles == 0 {
                    return None;
                }
                angles -= 1;
            }
            '{' => braces += 1,
            '}' => {
                if braces == 0 {
                    return None;
                }
                braces -= 1;
            }
            '(' => parentheses += 1,
            ')' => {
                if parentheses == 0 {
                    return None;
                }
                parentheses -= 1;
            }
            '[' => brackets += 1,
            ']' => {
                if brackets == 0 {
                    return None;
                }
                brackets -= 1;
            }
            ',' if angles == 0 && braces == 0 && parentheses == 0 && brackets == 0 => {
                let part = value[start..index].trim();
                if part.is_empty() {
                    return None;
                }
                parts.push(part);
                start = index + character.len_utf8();
            }
            _ => {}
        }
    }

    if quote.is_some() || angles != 0 || braces != 0 || parentheses != 0 || brackets != 0 {
        return None;
    }
    let tail = value[start..].trim();
    if tail.is_empty() {
        return None;
    }
    parts.push(tail);
    Some(parts)
}

fn typescript_literal_key_union(value: &str) -> Option<Vec<String>> {
    let parts = typescript_top_level_type_parts(value, '|')?;
    let mut keys = Vec::new();
    for part in parts {
        let raw = part.trim();
        let key = strip_quotes(raw)?;
        if key.is_empty() || key.len() > 256 {
            return None;
        }
        keys.push(key);
    }
    keys.sort();
    keys.dedup();
    if keys.is_empty() || keys.len() > 256 {
        None
    } else {
        Some(keys)
    }
}

fn typescript_type_alias_parents(type_value: &str) -> Option<Vec<String>> {
    let type_value = type_value.trim();
    // A single object literal. `{ a } | { b }` and `{ a } & { b }` also start with `{`
    // and end with `}`, so require exactly one top-level term.
    let single_term = typescript_top_level_type_parts(type_value, '|')
        .is_some_and(|parts| parts.len() == 1)
        && typescript_top_level_type_parts(type_value, '&').is_some_and(|parts| parts.len() == 1);
    if single_term && type_value.starts_with('{') && type_value.ends_with('}') {
        return Some(Vec::new());
    }
    if is_identifier(type_value) {
        return Some(vec![type_value.to_string()]);
    }

    let parts = typescript_top_level_type_parts(type_value, '&')?;
    if parts.len() < 2 {
        return None;
    }

    let mut parents = Vec::new();
    for part in parts {
        let part = part.trim();
        if is_identifier(part) {
            parents.push(part.to_string());
            continue;
        }
        if part.starts_with('{') && part.ends_with('}') {
            continue;
        }
        return None;
    }

    Some(parents)
}

fn typescript_top_level_type_parts(value: &str, separator: char) -> Option<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut braces = 0usize;
    let mut parentheses = 0usize;
    let mut brackets = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;

    for (index, character) in value.char_indices() {
        if let Some(active_quote) = quote {
            if escaped {
                escaped = false;
                continue;
            }
            if character == '\\' {
                escaped = true;
                continue;
            }
            if character == active_quote {
                quote = None;
            }
            continue;
        }

        match character {
            '"' | '\'' | '`' => quote = Some(character),
            '{' => braces += 1,
            '}' => {
                if braces == 0 {
                    return None;
                }
                braces -= 1;
            }
            '(' => parentheses += 1,
            ')' => {
                if parentheses == 0 {
                    return None;
                }
                parentheses -= 1;
            }
            '[' => brackets += 1,
            ']' => {
                if brackets == 0 {
                    return None;
                }
                brackets -= 1;
            }
            _ if character == separator && braces == 0 && parentheses == 0 && brackets == 0 => {
                let part = value[start..index].trim();
                if part.is_empty() {
                    return None;
                }
                parts.push(part);
                start = index + character.len_utf8();
            }
            _ => {}
        }
    }

    if quote.is_some() || braces != 0 || parentheses != 0 || brackets != 0 {
        return None;
    }
    let tail = value[start..].trim();
    if tail.is_empty() {
        return None;
    }
    parts.push(tail);
    Some(parts)
}

fn typescript_interface_parents(raw: &str) -> Option<Vec<String>> {
    let header = raw.split('{').next().unwrap_or(raw).trim();
    let Some((_, tail)) = header.split_once(" extends ") else {
        return Some(Vec::new());
    };
    let mut parents = Vec::new();
    for candidate in tail.split(',') {
        let candidate = candidate.trim();
        if !is_identifier(candidate) {
            return None;
        }
        parents.push(candidate.to_string());
    }
    if parents.is_empty() {
        None
    } else {
        Some(parents)
    }
}

fn typescript_property_belongs_directly_to_model(property: Node<'_>, model: Node<'_>) -> bool {
    let mut current = property;
    while let Some(parent) = current.parent() {
        if parent.start_byte() == model.start_byte() && parent.end_byte() == model.end_byte() {
            return true;
        }
        if parent.kind() == "property_signature" {
            return false;
        }
        current = parent;
    }
    false
}

fn typescript_direct_json_assertion_model(value: &str, request_name: &str) -> Option<String> {
    let (expression, type_name) = value.rsplit_once(" as ")?;
    let type_name = type_name.trim().trim_end_matches(';').trim();
    if !is_identifier(type_name) {
        return None;
    }

    let mut expression = expression.trim();
    for _ in 0..4 {
        let stripped = typescript_strip_balanced_outer_parentheses(expression);
        if stripped == expression {
            break;
        }
        expression = stripped;
    }
    let rest = expression.strip_prefix("await ")?;
    expression = rest.trim();
    for _ in 0..4 {
        let stripped = typescript_strip_balanced_outer_parentheses(expression);
        if stripped == expression {
            break;
        }
        expression = stripped;
    }

    (expression == format!("{request_name}.json()")).then(|| type_name.to_string())
}

fn typescript_strip_balanced_outer_parentheses(value: &str) -> &str {
    let value = value.trim();
    if !(value.starts_with('(') && value.ends_with(')')) {
        return value;
    }

    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (index, character) in value.char_indices() {
        if let Some(active_quote) = quote {
            if escaped {
                escaped = false;
                continue;
            }
            if character == '\\' {
                escaped = true;
                continue;
            }
            if character == active_quote {
                quote = None;
            }
            continue;
        }

        match character {
            '"' | '\'' | '`' => quote = Some(character),
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    return value;
                }
                depth -= 1;
                if depth == 0 && index + character.len_utf8() != value.len() {
                    return value;
                }
            }
            _ => {}
        }
    }

    if depth == 0 && quote.is_none() {
        value[1..value.len() - 1].trim()
    } else {
        value
    }
}

fn typescript_declared_variable_model(
    source: &str,
    declarator: Node<'_>,
    variable_name: &str,
) -> Option<String> {
    let raw = text(source, declarator)?.trim();
    let (left, _) = raw.split_once('=')?;
    let (binding, type_name) = left.split_once(':')?;
    if binding.trim() != variable_name {
        return None;
    }
    let type_name = type_name.trim();
    if !is_identifier(type_name) {
        return None;
    }
    Some(type_name.to_string())
}

fn nextjs_server_context_parameters(
    source: &str,
    handler: Node<'_>,
    function_text: &str,
) -> Vec<IndexedRouteParameter> {
    let mut parameters = Vec::new();
    let mut cookie_variables = Vec::new();
    let mut header_variables = Vec::new();

    for method in ["get", "getAll", "has"] {
        for prefix in ["cookies().", "cookies())."] {
            let marker = format!("{prefix}{method}(");
            for name in marker_quoted_arguments(function_text, &marker) {
                if !name.is_empty() && name.len() <= 256 {
                    parameters.push(route_parameter(&name, "cookie"));
                }
            }
        }
    }
    for prefix in ["headers().", "headers())."] {
        let marker = format!("{prefix}get(");
        for name in marker_quoted_arguments(function_text, &marker) {
            if !name.is_empty() && name.len() <= 256 {
                parameters.push(route_parameter(&name, "header"));
            }
        }
    }

    walk(handler, &mut |node| {
        if node.kind() != "variable_declarator" {
            return;
        }
        let Some(name_node) = node.child_by_field_name("name") else {
            return;
        };
        if name_node.kind() != "identifier" {
            return;
        }
        let Some(value_node) = node.child_by_field_name("value") else {
            return;
        };
        let Some(name) = text(source, name_node).map(str::trim) else {
            return;
        };
        let Some(value) = text(source, value_node).map(str::trim) else {
            return;
        };
        if !is_identifier(name) {
            return;
        }
        if value == "cookies()" || value == "await cookies()" {
            cookie_variables.push(name.to_string());
        }
        if value == "headers()" || value == "await headers()" {
            header_variables.push(name.to_string());
        }
    });

    for variable in cookie_variables {
        for method in ["get", "getAll", "has"] {
            let marker = format!("{variable}.{method}(");
            for name in marker_quoted_arguments(function_text, &marker) {
                if !name.is_empty() && name.len() <= 256 {
                    parameters.push(route_parameter(&name, "cookie"));
                }
            }
        }
    }
    for variable in header_variables {
        let marker = format!("{variable}.get(");
        for name in marker_quoted_arguments(function_text, &marker) {
            if !name.is_empty() && name.len() <= 256 {
                parameters.push(route_parameter(&name, "header"));
            }
        }
    }
    parameters
}

fn javascript_object_pattern_fields(value: &str) -> Vec<String> {
    let value = value.trim();
    let Some(inner) = value
        .strip_prefix('{')
        .and_then(|value| value.strip_suffix('}'))
    else {
        return Vec::new();
    };
    let mut fields = Vec::new();
    for item in inner.split(',') {
        let item = item.trim();
        if item.is_empty() || item.starts_with("...") {
            continue;
        }
        let property = item
            .split_once(':')
            .map(|(property, _)| property)
            .unwrap_or(item);
        let property = property
            .split_once('=')
            .map(|(property, _)| property)
            .unwrap_or(property)
            .trim();
        let name = strip_quotes(property).unwrap_or_else(|| property.to_string());
        if is_identifier(&name) && name.len() <= 256 {
            fields.push(name);
        }
    }
    fields.sort();
    fields.dedup();
    fields
}
fn extract_express_routes(
    source: &str,
    root: Node<'_>,
) -> (Vec<IndexedRoute>, Vec<IndexedRouteMount>) {
    let handlers = javascript_handlers(source, root);
    let (prefixes, mounts) = express_mount_prefixes(source, root);
    let mut routes = Vec::new();

    walk(root, &mut |node| {
        if node.kind() != "call_expression" {
            return;
        }
        let Some((router, method)) = member_call(source, node) else {
            return;
        };
        if !HTTP_METHODS.contains(&method.as_str()) {
            return;
        }
        let Some(arguments) = node.child_by_field_name("arguments") else {
            return;
        };
        let Some(path_node) = arguments.named_child(0) else {
            return;
        };
        let Some(path) = static_string(source, path_node) else {
            return;
        };

        let handler_args: Vec<Node<'_>> = (1..arguments.named_child_count())
            .filter_map(|index| arguments.named_child(index))
            .collect();
        let handler_name = handler_args
            .last()
            .and_then(|value| handler_reference(source, *value));

        let router_prefix = prefixes.get(&router).cloned().unwrap_or_default();
        let full_path = combine_paths(
            (!router_prefix.is_empty()).then_some(router_prefix.as_str()),
            &path,
        );
        let mut parameters = path_parameters(&full_path);
        for handler_arg in &handler_args {
            let handler_node = if is_function_like(*handler_arg) {
                Some(*handler_arg)
            } else {
                handler_reference(source, *handler_arg)
                    .filter(|name| !name.contains('.'))
                    .and_then(|name| handlers.get(&name).copied())
            };
            if let Some(handler) = handler_node {
                parameters.extend(express_handler_parameters(source, handler));
            }
        }
        normalize_parameters(&mut parameters);

        let request_content_type = if parameters.iter().any(|value| value.location == "json") {
            Some("application/json".to_string())
        } else if parameters.iter().any(|value| value.location == "form") {
            Some("application/x-www-form-urlencoded".to_string())
        } else {
            None
        };
        let start = node.start_position();
        let end = node.end_position();
        routes.push(IndexedRoute {
            framework: "express".to_string(),
            router_name: router,
            router_prefix,
            http_method: method.to_ascii_uppercase(),
            path_template: full_path,
            handler_name,
            parameters,
            request_content_type,
            start_line: start.row + 1,
            end_line: end.row + 1,
        });
    });
    (routes, mounts)
}

fn javascript_handler_inputs(source: &str, root: Node<'_>) -> Vec<IndexedHandlerInput> {
    let mut output = Vec::new();
    for (handler_name, node) in javascript_handlers(source, root) {
        let mut parameters = express_handler_parameters(source, node);
        normalize_parameters(&mut parameters);
        if parameters.is_empty() {
            continue;
        }
        let start = node.start_position();
        let end = node.end_position();
        output.push(IndexedHandlerInput {
            handler_name,
            parameters,
            start_line: start.row + 1,
            end_line: end.row + 1,
        });
    }
    output
}

fn handler_reference(source: &str, node: Node<'_>) -> Option<String> {
    if node.kind() == "identifier" {
        return text(source, node).map(ToString::to_string);
    }
    if node.kind() != "member_expression" {
        return None;
    }
    let object = node.child_by_field_name("object")?;
    let property = node.child_by_field_name("property")?;
    let object = text(source, object)?.trim();
    let property = text(source, property)?.trim();
    if is_identifier(object) && is_identifier(property) {
        Some(format!("{object}.{property}"))
    } else {
        None
    }
}

fn javascript_handlers<'a>(source: &str, root: Node<'a>) -> BTreeMap<String, Node<'a>> {
    let mut handlers = BTreeMap::new();
    walk(root, &mut |node| match node.kind() {
        "function_declaration" => {
            if let (Some(name), Some(_body)) = (
                node.child_by_field_name("name")
                    .and_then(|value| text(source, value)),
                node.child_by_field_name("body"),
            ) {
                handlers.insert(name.to_string(), node);
            }
        }
        "variable_declarator" => {
            let Some(name_node) = node.child_by_field_name("name") else {
                return;
            };
            let Some(value_node) = node.child_by_field_name("value") else {
                return;
            };
            if name_node.kind() == "identifier" && is_function_like(value_node) {
                if let Some(name) = text(source, name_node) {
                    handlers.insert(name.to_string(), value_node);
                }
            }
        }
        _ => {}
    });
    handlers
}

fn express_mount_prefixes(
    source: &str,
    root: Node<'_>,
) -> (BTreeMap<String, String>, Vec<IndexedRouteMount>) {
    let mut prefixes = BTreeMap::<String, String>::new();
    let mut mounts = Vec::new();
    walk(root, &mut |node| {
        if node.kind() != "call_expression" {
            return;
        }
        let Some((parent_router, method)) = member_call(source, node) else {
            return;
        };
        if method != "use" {
            return;
        }
        let Some(arguments) = node.child_by_field_name("arguments") else {
            return;
        };
        let Some(prefix_node) = arguments.named_child(0) else {
            return;
        };
        let Some(prefix) = static_string(source, prefix_node) else {
            return;
        };
        let Some(child_router) = arguments
            .named_child(1)
            .filter(|value| value.kind() == "identifier")
            .and_then(|value| text(source, value))
        else {
            return;
        };
        let start = node.start_position();
        let end = node.end_position();
        mounts.push(IndexedRouteMount {
            framework: "express".to_string(),
            parent_router,
            mounted_binding: child_router.to_string(),
            prefix: normalize_path(&prefix),
            prefix_mode: "prepend".to_string(),
            start_line: start.row + 1,
            end_line: end.row + 1,
        });
        prefixes
            .entry(child_router.to_string())
            .and_modify(|existing| {
                if prefix.len() > existing.len() {
                    *existing = normalize_path(&prefix);
                }
            })
            .or_insert_with(|| normalize_path(&prefix));
    });
    (prefixes, mounts)
}

fn express_handler_parameters(source: &str, handler: Node<'_>) -> Vec<IndexedRouteParameter> {
    let Some(request_name) = request_parameter_name(source, handler) else {
        return Vec::new();
    };
    let mut parameters = Vec::new();

    walk(handler, &mut |node| {
        if node.kind() == "member_expression" {
            if let Some(value) = text(source, node) {
                let parts: Vec<&str> = value.split('.').map(str::trim).collect();
                if parts.len() == 3 && parts[0] == request_name {
                    let location = match parts[1] {
                        "body" => Some("json"),
                        "query" => Some("query"),
                        "params" => Some("path"),
                        _ => None,
                    };
                    if let Some(location) = location {
                        if is_identifier(parts[2]) {
                            parameters.push(IndexedRouteParameter {
                                name: parts[2].to_string(),
                                location: location.to_string(),
                            });
                        }
                    }
                }
            }
        }
        if node.kind() == "variable_declarator" {
            let Some(value_node) = node.child_by_field_name("value") else {
                return;
            };
            let Some(value) = text(source, value_node) else {
                return;
            };
            let location = if value.trim() == format!("{request_name}.body") {
                Some("json")
            } else if value.trim() == format!("{request_name}.query") {
                Some("query")
            } else if value.trim() == format!("{request_name}.params") {
                Some("path")
            } else {
                None
            };
            let Some(location) = location else {
                return;
            };
            let Some(name_node) = node.child_by_field_name("name") else {
                return;
            };
            collect_identifiers(source, name_node, &mut |name| {
                parameters.push(IndexedRouteParameter {
                    name: name.to_string(),
                    location: location.to_string(),
                });
            });
        }
    });

    parameters
}

fn request_parameter_name(source: &str, node: Node<'_>) -> Option<String> {
    if let Some(parameters) = node.child_by_field_name("parameters") {
        let mut first = None;
        collect_identifiers(source, parameters, &mut |name| {
            if first.is_none() {
                first = Some(name.to_string());
            }
        });
        if first.is_some() {
            return first;
        }
    }
    node.child_by_field_name("parameter")
        .and_then(|value| text(source, value))
        .map(str::trim)
        .filter(|value| is_identifier(value))
        .map(ToString::to_string)
}

fn extract_fastapi_routes(
    source: &str,
    root: Node<'_>,
) -> (Vec<IndexedRoute>, Vec<IndexedRouteMount>) {
    let model_fields = pydantic_model_fields(source, root);
    let local_aliases = pydantic_local_alias_constants(source, root);
    let (router_prefixes, mounts) = fastapi_router_prefixes(source, root);
    let mut routes = Vec::new();

    walk(root, &mut |node| {
        if node.kind() != "decorated_definition" {
            return;
        }
        let function = named_children(node)
            .into_iter()
            .find(|child| child.kind() == "function_definition");
        let Some(function) = function else {
            return;
        };
        let handler_name = function
            .child_by_field_name("name")
            .and_then(|value| text(source, value))
            .map(ToString::to_string);

        for decorator in named_children(node)
            .into_iter()
            .filter(|child| child.kind() == "decorator")
        {
            let Some(decorator_text) = text(source, decorator) else {
                continue;
            };
            let Some((router, method, path)) = parse_fastapi_decorator(decorator_text) else {
                continue;
            };
            let prefix = router_prefixes.get(&router).map(String::as_str);
            let router_prefix = prefix.unwrap_or("").to_string();
            let full_path = combine_paths(prefix, &path);
            let mut parameters = path_parameters(&full_path);
            parameters.extend(fastapi_function_parameters(
                source,
                function,
                &full_path,
                &model_fields,
                &local_aliases,
            ));
            normalize_parameters(&mut parameters);
            let request_content_type = if parameters.iter().any(|value| value.location == "json") {
                Some("application/json".to_string())
            } else if parameters.iter().any(|value| value.location == "form") {
                Some("application/x-www-form-urlencoded".to_string())
            } else {
                None
            };
            let start = decorator.start_position();
            let end = function.end_position();
            routes.push(IndexedRoute {
                framework: "fastapi".to_string(),
                router_name: router,
                router_prefix,
                http_method: method.to_ascii_uppercase(),
                path_template: full_path,
                handler_name: handler_name.clone(),
                parameters,
                request_content_type,
                start_line: start.row + 1,
                end_line: end.row + 1,
            });
        }
    });

    (routes, mounts)
}

fn extract_django_routes(
    source: &str,
    root: Node<'_>,
) -> (Vec<IndexedRoute>, Vec<IndexedHandlerInput>) {
    if !source.contains("django.urls") || !source.contains("django.views.decorators.http") {
        return (Vec::new(), Vec::new());
    }

    let handler_methods = django_handler_methods(source, root);
    if handler_methods.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let handler_inputs = django_handler_inputs(source, root, &handler_methods);
    let handler_parameters: BTreeMap<String, Vec<IndexedRouteParameter>> = handler_inputs
        .iter()
        .map(|input| (input.handler_name.clone(), input.parameters.clone()))
        .collect();

    let mut routes = Vec::new();
    walk(root, &mut |node| {
        if node.kind() != "call" {
            return;
        }
        let Some(value) = text(source, node).map(str::trim) else {
            return;
        };
        let Some(call_tail) = value.strip_prefix("path(") else {
            return;
        };
        let Some(route_literal) = first_quoted_string(call_tail) else {
            return;
        };
        let Some(handler_name) = django_path_handler_name(call_tail) else {
            return;
        };
        let Some(methods) = handler_methods.get(&handler_name) else {
            return;
        };

        let full_path = normalize_path(&route_literal);
        let base_parameters = path_parameters(&full_path);
        let start = node.start_position();
        let end = node.end_position();
        for method in methods {
            let mut parameters = base_parameters.clone();
            if let Some(handler) = handler_parameters.get(&handler_name) {
                parameters.extend(
                    handler
                        .iter()
                        .filter(|parameter| {
                            !matches!(parameter.location.as_str(), "form" | "json")
                                || !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS")
                        })
                        .cloned(),
                );
            }
            normalize_parameters(&mut parameters);
            let has_json = parameters
                .iter()
                .any(|parameter| parameter.location == "json");
            let has_form = parameters
                .iter()
                .any(|parameter| parameter.location == "form");
            let request_content_type = if has_json && has_form {
                parameters
                    .retain(|parameter| !matches!(parameter.location.as_str(), "json" | "form"));
                None
            } else if has_json {
                Some("application/json".to_string())
            } else if has_form {
                Some("application/x-www-form-urlencoded".to_string())
            } else {
                None
            };
            routes.push(IndexedRoute {
                framework: "django".to_string(),
                router_name: "urlpatterns".to_string(),
                router_prefix: String::new(),
                http_method: method.clone(),
                path_template: full_path.clone(),
                handler_name: Some(handler_name.clone()),
                parameters,
                request_content_type,
                start_line: start.row + 1,
                end_line: end.row + 1,
            });
        }
    });
    (routes, handler_inputs)
}

fn django_handler_inputs(
    source: &str,
    root: Node<'_>,
    handler_methods: &BTreeMap<String, Vec<String>>,
) -> Vec<IndexedHandlerInput> {
    let mut output = Vec::new();
    walk(root, &mut |node| {
        if node.kind() != "decorated_definition" {
            return;
        }
        let Some(function) = named_children(node)
            .into_iter()
            .find(|child| child.kind() == "function_definition")
        else {
            return;
        };
        let Some(name) = function
            .child_by_field_name("name")
            .and_then(|value| text(source, value))
            .map(str::trim)
        else {
            return;
        };
        if !handler_methods.contains_key(name) {
            return;
        }
        let mut parameters = django_handler_parameters(source, function);
        normalize_parameters(&mut parameters);
        if parameters.is_empty() {
            return;
        }
        let start = function.start_position();
        let end = function.end_position();
        output.push(IndexedHandlerInput {
            handler_name: name.to_string(),
            parameters,
            start_line: start.row + 1,
            end_line: end.row + 1,
        });
    });
    output
}

fn django_handler_parameters(source: &str, function: Node<'_>) -> Vec<IndexedRouteParameter> {
    let Some(function_text) = text(source, function) else {
        return Vec::new();
    };
    let Some(request_name) = request_parameter_name(source, function) else {
        return Vec::new();
    };

    let mut parameters = Vec::new();
    for (collection, location) in [
        (format!("{request_name}.GET"), "query"),
        (format!("{request_name}.POST"), "form"),
        (format!("{request_name}.headers"), "header"),
        (format!("{request_name}.COOKIES"), "cookie"),
    ] {
        for method in ["get", "getlist"] {
            let marker = format!("{collection}.{method}(");
            for name in marker_quoted_arguments(function_text, &marker) {
                if !name.is_empty() && name.len() <= 256 {
                    parameters.push(route_parameter(&name, location));
                }
            }
        }
        let marker = format!("{collection}[");
        for name in marker_quoted_subscripts(function_text, &marker) {
            if !name.is_empty() && name.len() <= 256 {
                parameters.push(route_parameter(&name, location));
            }
        }
    }

    let mut aliases = BTreeMap::<String, String>::new();
    walk(function, &mut |node| {
        if node.kind() != "assignment" {
            return;
        }
        let Some(left) = node.child_by_field_name("left") else {
            return;
        };
        let Some(right) = node.child_by_field_name("right") else {
            return;
        };
        let Some(name) = text(source, left).map(str::trim) else {
            return;
        };
        if !is_identifier(name) {
            return;
        }
        let Some(value) = text(source, right).map(str::trim) else {
            return;
        };
        let location = if value == format!("{request_name}.GET") {
            Some("query")
        } else if value == format!("{request_name}.POST") {
            Some("form")
        } else if value == format!("{request_name}.headers") {
            Some("header")
        } else if value == format!("{request_name}.COOKIES") {
            Some("cookie")
        } else if source.contains("import json")
            && value.starts_with("json.loads(")
            && value.contains(&format!("{request_name}.body"))
        {
            Some("json")
        } else {
            None
        };
        if let Some(location) = location {
            aliases.insert(name.to_string(), location.to_string());
        }
    });

    for (alias, location) in aliases {
        for method in ["get", "getlist"] {
            let marker = format!("{alias}.{method}(");
            for name in marker_quoted_arguments(function_text, &marker) {
                if !name.is_empty() && name.len() <= 256 {
                    parameters.push(route_parameter(&name, &location));
                }
            }
        }
        let marker = format!("{alias}[");
        for name in marker_quoted_subscripts(function_text, &marker) {
            if !name.is_empty() && name.len() <= 256 {
                parameters.push(route_parameter(&name, &location));
            }
        }
    }
    parameters
}

fn django_handler_methods(source: &str, root: Node<'_>) -> BTreeMap<String, Vec<String>> {
    let mut output = BTreeMap::new();
    walk(root, &mut |node| {
        if node.kind() != "decorated_definition" {
            return;
        }
        let Some(function) = named_children(node)
            .into_iter()
            .find(|child| child.kind() == "function_definition")
        else {
            return;
        };
        let Some(name) = function
            .child_by_field_name("name")
            .and_then(|value| text(source, value))
            .map(str::trim)
        else {
            return;
        };
        if !is_identifier(name) {
            return;
        }

        let mut methods = Vec::new();
        for decorator in named_children(node)
            .into_iter()
            .filter(|child| child.kind() == "decorator")
        {
            let Some(raw) = text(source, decorator).map(str::trim) else {
                continue;
            };
            let normalized = raw.trim_start_matches('@').trim();
            if normalized.ends_with("require_GET") {
                methods.push("GET".to_string());
            } else if normalized.ends_with("require_POST") {
                methods.push("POST".to_string());
            } else if normalized.ends_with("require_safe") {
                methods.extend(["GET".to_string(), "HEAD".to_string()]);
            } else if normalized.contains("require_http_methods(") {
                for method in quoted_strings(normalized) {
                    let upper = method.to_ascii_uppercase();
                    if HTTP_METHODS
                        .iter()
                        .any(|known| known.eq_ignore_ascii_case(&upper))
                    {
                        methods.push(upper);
                    }
                }
            }
        }
        methods.sort();
        methods.dedup();
        if !methods.is_empty() {
            output.insert(name.to_string(), methods);
        }
    });
    output
}

fn django_path_handler_name(call_tail: &str) -> Option<String> {
    let (quote_index, quote) = call_tail
        .char_indices()
        .find(|(_, character)| matches!(character, '"' | '\''))?;
    let after_open = &call_tail[quote_index + quote.len_utf8()..];
    let close_relative = after_open.find(quote)?;
    let after_literal = &after_open[close_relative + quote.len_utf8()..];
    let after_comma = after_literal.trim_start().strip_prefix(',')?.trim_start();
    let candidate = after_comma.split([',', ')']).next().unwrap_or("").trim();
    if is_identifier(candidate) {
        Some(candidate.to_string())
    } else {
        None
    }
}

fn extract_flask_routes(
    source: &str,
    root: Node<'_>,
) -> (
    Vec<IndexedRoute>,
    Vec<IndexedRouteMount>,
    Vec<IndexedHandlerInput>,
) {
    let (prefixes, mounts) = flask_router_prefixes(source, root);
    if prefixes.is_empty() {
        return (Vec::new(), mounts, Vec::new());
    }
    let mut routes = Vec::new();
    let mut handler_inputs = Vec::new();

    walk(root, &mut |node| {
        if node.kind() != "decorated_definition" {
            return;
        }
        let Some(function) = named_children(node)
            .into_iter()
            .find(|child| child.kind() == "function_definition")
        else {
            return;
        };
        let handler_name = function
            .child_by_field_name("name")
            .and_then(|value| text(source, value))
            .map(ToString::to_string);
        let mut handler_parameters = flask_handler_parameters(source, function);
        normalize_parameters(&mut handler_parameters);
        let mut matched_route = false;

        for decorator in named_children(node)
            .into_iter()
            .filter(|child| child.kind() == "decorator")
        {
            let Some(raw) = text(source, decorator) else {
                continue;
            };
            let Some((router, methods, path)) = parse_flask_decorator(raw, &prefixes) else {
                continue;
            };
            matched_route = true;
            let router_prefix = prefixes.get(&router).cloned().unwrap_or_default();
            let full_path = combine_paths(
                (!router_prefix.is_empty()).then_some(router_prefix.as_str()),
                &path,
            );
            let mut parameters = path_parameters(&full_path);
            parameters.extend(handler_parameters.iter().cloned());
            normalize_parameters(&mut parameters);
            let request_content_type = if parameters.iter().any(|value| value.location == "json") {
                Some("application/json".to_string())
            } else if parameters.iter().any(|value| value.location == "form") {
                Some("application/x-www-form-urlencoded".to_string())
            } else {
                None
            };
            let start = decorator.start_position();
            let end = function.end_position();
            for method in methods {
                routes.push(IndexedRoute {
                    framework: "flask".to_string(),
                    router_name: router.clone(),
                    router_prefix: router_prefix.clone(),
                    http_method: method,
                    path_template: full_path.clone(),
                    handler_name: handler_name.clone(),
                    parameters: parameters.clone(),
                    request_content_type: request_content_type.clone(),
                    start_line: start.row + 1,
                    end_line: end.row + 1,
                });
            }
        }

        if matched_route && !handler_parameters.is_empty() {
            if let Some(handler_name) = handler_name {
                let start = function.start_position();
                let end = function.end_position();
                handler_inputs.push(IndexedHandlerInput {
                    handler_name,
                    parameters: handler_parameters,
                    start_line: start.row + 1,
                    end_line: end.row + 1,
                });
            }
        }
    });

    (routes, mounts, handler_inputs)
}

fn flask_handler_parameters(source: &str, function: Node<'_>) -> Vec<IndexedRouteParameter> {
    let Some(function_text) = text(source, function) else {
        return Vec::new();
    };
    let mut parameters = Vec::new();

    for (collection, location) in [
        ("request.args", "query"),
        ("request.form", "form"),
        ("request.headers", "header"),
        ("request.cookies", "cookie"),
        ("request.json", "json"),
    ] {
        for method in ["get", "getlist"] {
            let marker = format!("{collection}.{method}(");
            for name in marker_quoted_arguments(function_text, &marker) {
                if !name.is_empty() && name.len() <= 256 {
                    parameters.push(route_parameter(&name, location));
                }
            }
        }
        let marker = format!("{collection}[");
        for name in marker_quoted_subscripts(function_text, &marker) {
            if !name.is_empty() && name.len() <= 256 {
                parameters.push(route_parameter(&name, location));
            }
        }
    }

    for method in ["get", "getlist"] {
        let marker = format!("request.get_json().{method}(");
        for name in marker_quoted_arguments(function_text, &marker) {
            if !name.is_empty() && name.len() <= 256 {
                parameters.push(route_parameter(&name, "json"));
            }
        }
    }
    for name in marker_quoted_subscripts(function_text, "request.get_json()[") {
        if !name.is_empty() && name.len() <= 256 {
            parameters.push(route_parameter(&name, "json"));
        }
    }

    let mut aliases = BTreeMap::<String, String>::new();
    walk(function, &mut |node| {
        if node.kind() != "assignment" {
            return;
        }
        let Some(left) = node.child_by_field_name("left") else {
            return;
        };
        let Some(right) = node.child_by_field_name("right") else {
            return;
        };
        let Some(name) = text(source, left).map(str::trim) else {
            return;
        };
        if !is_identifier(name) {
            return;
        }
        let Some(value) = text(source, right).map(str::trim) else {
            return;
        };
        let location = match value {
            "request.args" => Some("query"),
            "request.form" => Some("form"),
            "request.headers" => Some("header"),
            "request.cookies" => Some("cookie"),
            "request.json" => Some("json"),
            _ if value.starts_with("request.get_json(") => Some("json"),
            _ => None,
        };
        if let Some(location) = location {
            aliases.insert(name.to_string(), location.to_string());
        }
    });

    for (alias, location) in aliases {
        for method in ["get", "getlist"] {
            let marker = format!("{alias}.{method}(");
            for name in marker_quoted_arguments(function_text, &marker) {
                if !name.is_empty() && name.len() <= 256 {
                    parameters.push(route_parameter(&name, &location));
                }
            }
        }
        let marker = format!("{alias}[");
        for name in marker_quoted_subscripts(function_text, &marker) {
            if !name.is_empty() && name.len() <= 256 {
                parameters.push(route_parameter(&name, &location));
            }
        }
    }

    parameters
}

fn marker_quoted_subscripts(value: &str, marker: &str) -> Vec<String> {
    let mut output = Vec::new();
    let mut offset = 0usize;
    while let Some(relative) = value[offset..].find(marker) {
        let start = offset + relative + marker.len();
        let tail = value[start..].trim_start();
        let Some(quote) = tail
            .chars()
            .next()
            .filter(|value| matches!(value, '"' | '\''))
        else {
            offset = start;
            continue;
        };
        let quoted = &tail[quote.len_utf8()..];
        if let Some(end) = quoted.find(quote) {
            let remainder = quoted[end + quote.len_utf8()..].trim_start();
            if remainder.starts_with(']') {
                output.push(quoted[..end].to_string());
            }
        }
        offset = start;
    }
    output
}
fn flask_router_prefixes(
    source: &str,
    root: Node<'_>,
) -> (BTreeMap<String, String>, Vec<IndexedRouteMount>) {
    let mut prefixes = BTreeMap::new();
    let mut mounts = Vec::new();

    walk(root, &mut |node| {
        if node.kind() == "assignment" {
            let Some(left) = node.child_by_field_name("left") else {
                return;
            };
            let Some(right) = node.child_by_field_name("right") else {
                return;
            };
            let Some(name) = text(source, left).map(str::trim) else {
                return;
            };
            let Some(value) = text(source, right) else {
                return;
            };
            if !is_identifier(name) {
                return;
            }
            if value.contains("Flask(") {
                prefixes.insert(name.to_string(), "/".to_string());
            } else if value.contains("Blueprint(") {
                let prefix = keyword_string(value, "url_prefix")
                    .map(|value| normalize_path(&value))
                    .unwrap_or_else(|| "/".to_string());
                prefixes.insert(name.to_string(), prefix);
            }
        }

        if !node.kind().contains("call") {
            return;
        }
        let Some(value) = text(source, node) else {
            return;
        };
        let Some(open) = value.find(".register_blueprint(") else {
            return;
        };
        let parent_router = value[..open].trim();
        if !is_identifier(parent_router) {
            return;
        }
        let tail = &value[open + ".register_blueprint(".len()..];
        let child = tail
            .split([',', ')'])
            .next()
            .map(str::trim)
            .filter(|candidate| is_identifier(candidate));
        let Some(child) = child else {
            return;
        };
        let explicit_prefix =
            keyword_string(value, "url_prefix").map(|value| normalize_path(&value));
        if let Some(prefix) = explicit_prefix.as_ref() {
            if prefixes.contains_key(child) {
                prefixes.insert(child.to_string(), prefix.clone());
            }
        }
        let prefix_mode = if explicit_prefix.is_some() {
            "override_router_prefix"
        } else {
            "prepend"
        };
        let prefix = explicit_prefix.unwrap_or_else(|| "/".to_string());
        let start = node.start_position();
        let end = node.end_position();
        mounts.push(IndexedRouteMount {
            framework: "flask".to_string(),
            parent_router: parent_router.to_string(),
            mounted_binding: child.to_string(),
            prefix,
            prefix_mode: prefix_mode.to_string(),
            start_line: start.row + 1,
            end_line: end.row + 1,
        });
    });

    (prefixes, mounts)
}

fn parse_flask_decorator(
    value: &str,
    routers: &BTreeMap<String, String>,
) -> Option<(String, Vec<String>, String)> {
    let trimmed = value.trim().trim_start_matches('@');
    let open = trimmed.find('(')?;
    let member = trimmed[..open].trim();
    let (router, method) = member.rsplit_once('.')?;
    if !is_identifier(router) || !routers.contains_key(router) {
        return None;
    }
    let path = first_quoted_string(&trimmed[open + 1..])?;
    if method == "route" {
        let methods = keyword_quoted_strings(trimmed, "methods");
        let methods = if methods.is_empty() {
            vec!["GET".to_string()]
        } else {
            methods
                .into_iter()
                .map(|method| method.to_ascii_uppercase())
                .filter(|method| {
                    HTTP_METHODS
                        .iter()
                        .any(|known| known.eq_ignore_ascii_case(method))
                })
                .collect()
        };
        if methods.is_empty() {
            return None;
        }
        return Some((router.to_string(), methods, path));
    }
    if HTTP_METHODS.contains(&method.to_ascii_lowercase().as_str()) {
        return Some((router.to_string(), vec![method.to_ascii_uppercase()], path));
    }
    None
}

fn extract_laravel_routes(
    source: &str,
    root: Node<'_>,
) -> (
    Vec<IndexedRoute>,
    Vec<IndexedRouteMount>,
    Vec<IndexedHandlerInput>,
) {
    let handler_inputs = laravel_handler_inputs(source, root);
    let mut routes = Vec::new();
    walk(root, &mut |node| {
        if !node.kind().contains("call") {
            return;
        }
        let Some(value) = text(source, node).map(str::trim) else {
            return;
        };
        let Some(tail) = value.strip_prefix("Route::") else {
            return;
        };
        let Some(open) = tail.find('(') else {
            return;
        };
        let method = tail[..open].trim().to_ascii_lowercase();
        let Some(path) = first_quoted_string(&tail[open + 1..]) else {
            return;
        };
        let group_prefix = laravel_ancestor_prefix(source, node);
        let start = node.start_position();
        let end = node.end_position();

        if matches!(method.as_str(), "resource" | "apiresource") {
            // `Route::resource(...)->parameters(...)` is visited twice: the inner call
            // lacks the chained overrides, so let the outermost chained call expand it.
            if node.parent().is_some_and(|parent| {
                parent.kind().contains("call") && parent.start_byte() == node.start_byte()
            }) {
                return;
            }
            let base = combine_paths(group_prefix.as_deref(), &path);
            let Some(parameter) = laravel_effective_resource_parameter(value, &base) else {
                return;
            };
            let controller = laravel_controller_class(value);
            let member = format!("{base}/{{{parameter}}}");
            let mut expanded = vec![
                ("GET", base.clone(), "index"),
                ("POST", base.clone(), "store"),
                ("GET", member.clone(), "show"),
                ("PUT", member.clone(), "update"),
                ("PATCH", member.clone(), "update"),
                ("DELETE", member.clone(), "destroy"),
            ];
            if method == "resource" {
                expanded.push(("GET", format!("{base}/create"), "create"));
                expanded.push(("GET", format!("{member}/edit"), "edit"));
            }
            for (http_method, resource_path, action) in expanded {
                let handler_name = controller
                    .as_deref()
                    .map(|controller| format!("{controller}.{action}"));
                push_laravel_indexed_route(
                    &mut routes,
                    http_method,
                    resource_path,
                    group_prefix.as_deref(),
                    handler_name,
                    start.row + 1,
                    end.row + 1,
                );
            }
            return;
        }

        if !HTTP_METHODS.contains(&method.as_str()) {
            return;
        }
        let full_path = combine_paths(group_prefix.as_deref(), &path);
        push_laravel_indexed_route(
            &mut routes,
            &method.to_ascii_uppercase(),
            full_path,
            group_prefix.as_deref(),
            laravel_route_handler_reference(value),
            start.row + 1,
            end.row + 1,
        );
    });
    (routes, Vec::new(), handler_inputs)
}

fn push_laravel_indexed_route(
    routes: &mut Vec<IndexedRoute>,
    method: &str,
    path_template: String,
    router_prefix: Option<&str>,
    handler_name: Option<String>,
    start_line: usize,
    end_line: usize,
) {
    let mut parameters = path_parameters(&path_template);
    normalize_parameters(&mut parameters);
    routes.push(IndexedRoute {
        framework: "laravel".to_string(),
        router_name: "Route".to_string(),
        router_prefix: router_prefix.unwrap_or("").to_string(),
        http_method: method.to_ascii_uppercase(),
        path_template,
        handler_name,
        parameters,
        request_content_type: None,
        start_line,
        end_line,
    });
}

fn laravel_route_handler_reference(value: &str) -> Option<String> {
    let controller = laravel_controller_class(value);
    let quoted = quoted_strings(value);

    if let Some(controller) = controller {
        let action = quoted
            .iter()
            .skip(1)
            .find(|candidate| is_identifier(candidate))
            .cloned()
            .unwrap_or_else(|| "__invoke".to_string());
        return Some(format!("{controller}.{action}"));
    }

    for candidate in quoted.iter().skip(1) {
        if let Some((controller, action)) = candidate.split_once('@') {
            let controller = controller
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(controller)
                .trim();
            let action = action.trim();
            if is_identifier(controller) && is_identifier(action) {
                return Some(format!("{controller}.{action}"));
            }
        }
    }
    None
}

fn laravel_controller_class(value: &str) -> Option<String> {
    let index = value.rfind("::class")?;
    let before = value[..index].trim_end();
    let start = before
        .char_indices()
        .rev()
        .find(|(_, character)| !(*character == '_' || character.is_ascii_alphanumeric()))
        .map(|(index, character)| index + character.len_utf8())
        .unwrap_or(0);
    let controller = before[start..].trim();
    if is_identifier(controller) && controller != "Route" {
        Some(controller.to_string())
    } else {
        None
    }
}

fn laravel_handler_inputs(source: &str, root: Node<'_>) -> Vec<IndexedHandlerInput> {
    let mut output = Vec::new();
    walk(root, &mut |node| {
        if node.kind() != "method_declaration" {
            return;
        }
        let Some(name) = node
            .child_by_field_name("name")
            .and_then(|value| text(source, value))
            .map(str::trim)
        else {
            return;
        };
        if !is_identifier(name) {
            return;
        }
        let Some(method_text) = text(source, node) else {
            return;
        };
        let mut parameters = laravel_request_parameters(method_text);
        normalize_parameters(&mut parameters);
        if parameters.is_empty() {
            return;
        }
        let start = node.start_position();
        let end = node.end_position();
        output.push(IndexedHandlerInput {
            handler_name: name.to_string(),
            parameters,
            start_line: start.row + 1,
            end_line: end.row + 1,
        });
    });
    output.extend(laravel_form_request_inputs(source, root));
    output
}

fn laravel_form_request_inputs(source: &str, root: Node<'_>) -> Vec<IndexedHandlerInput> {
    let mut output = Vec::new();
    walk(root, &mut |node| {
        if node.kind() != "class_declaration" {
            return;
        }
        let Some(class_text) = text(source, node) else {
            return;
        };
        let extends_form_request = class_text.contains("extends FormRequest")
            || class_text.contains("extends \\Illuminate\\Foundation\\Http\\FormRequest");
        if !extends_form_request {
            return;
        }
        let Some(class_name) = node
            .child_by_field_name("name")
            .and_then(|value| text(source, value))
            .map(str::trim)
        else {
            return;
        };
        if !is_identifier(class_name) {
            return;
        }

        let mut rules_method: Option<Node<'_>> = None;
        walk(node, &mut |child| {
            if rules_method.is_some() || child.kind() != "method_declaration" {
                return;
            }
            let Some(name) = child
                .child_by_field_name("name")
                .and_then(|value| text(source, value))
                .map(str::trim)
            else {
                return;
            };
            if name == "rules" {
                rules_method = Some(child);
            }
        });
        let Some(rules_method) = rules_method else {
            return;
        };
        let Some(rules_text) = text(source, rules_method) else {
            return;
        };
        let mut parameters: Vec<IndexedRouteParameter> =
            php_top_level_return_array_keys(rules_text)
                .into_iter()
                .map(|name| route_parameter(&name, "body"))
                .collect();
        normalize_parameters(&mut parameters);
        if parameters.is_empty() {
            return;
        }
        let start = rules_method.start_position();
        let end = rules_method.end_position();
        output.push(IndexedHandlerInput {
            handler_name: class_name.to_string(),
            parameters,
            start_line: start.row + 1,
            end_line: end.row + 1,
        });
    });
    output
}

fn php_top_level_return_array_keys(method_text: &str) -> Vec<String> {
    let Some(return_index) = method_text.find("return") else {
        return Vec::new();
    };
    php_static_short_array_keys(&method_text[return_index + "return".len()..])
}

fn php_static_short_array_keys_after(value: &str, marker: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut offset = 0usize;
    while let Some(relative) = value[offset..].find(marker) {
        let start = offset + relative + marker.len();
        keys.extend(php_static_short_array_keys(&value[start..]));
        offset = start;
        if offset >= value.len() {
            break;
        }
    }
    keys.sort();
    keys.dedup();
    keys
}

fn php_static_short_array_keys(value: &str) -> Vec<String> {
    let value = value.trim_start();
    if !value.starts_with('[') {
        return Vec::new();
    }
    let bytes = value.as_bytes();
    let mut index = 1usize;
    let mut depth = 1usize;
    let mut keys = Vec::new();

    while index < bytes.len() && depth > 0 {
        match bytes[index] {
            b'[' => {
                depth += 1;
                index += 1;
            }
            b']' => {
                depth = depth.saturating_sub(1);
                index += 1;
            }
            quote @ (b'\'' | b'"') => {
                let start = index + 1;
                index += 1;
                let mut escaped = false;
                while index < bytes.len() {
                    let byte = bytes[index];
                    if escaped {
                        escaped = false;
                        index += 1;
                        continue;
                    }
                    if byte == b'\\' {
                        escaped = true;
                        index += 1;
                        continue;
                    }
                    if byte == quote {
                        break;
                    }
                    index += 1;
                }
                if index >= bytes.len() {
                    break;
                }
                let end = index;
                index += 1;
                if depth != 1 {
                    continue;
                }
                let mut lookahead = index;
                while lookahead < bytes.len() && bytes[lookahead].is_ascii_whitespace() {
                    lookahead += 1;
                }
                if lookahead + 1 >= bytes.len()
                    || bytes[lookahead] != b'='
                    || bytes[lookahead + 1] != b'>'
                {
                    continue;
                }
                let Ok(candidate) = std::str::from_utf8(&bytes[start..end]) else {
                    continue;
                };
                let candidate = candidate.trim();
                if !candidate.is_empty() && candidate.len() <= 256 {
                    keys.push(candidate.to_string());
                }
            }
            _ => index += 1,
        }
    }

    keys.sort();
    keys.dedup();
    keys
}
fn laravel_request_parameters(method_text: &str) -> Vec<IndexedRouteParameter> {
    let request_variables = laravel_request_variables(method_text);
    let mut parameters = Vec::new();
    for variable in &request_variables {
        for (method, location) in [
            ("query", "query"),
            ("header", "header"),
            ("cookie", "cookie"),
            ("json", "json"),
            ("post", "form"),
            ("route", "path"),
        ] {
            let marker = format!("${variable}->{method}(");
            for name in marker_quoted_arguments(method_text, &marker) {
                if !name.is_empty() && name.len() <= 256 {
                    parameters.push(route_parameter(&name, location));
                }
            }
        }
        let json_bag = format!("${variable}->json()->get(");
        for name in marker_quoted_arguments(method_text, &json_bag) {
            if !name.is_empty() && name.len() <= 256 {
                parameters.push(route_parameter(&name, "json"));
            }
        }
    }

    for (method, location) in [
        ("query", "query"),
        ("header", "header"),
        ("cookie", "cookie"),
        ("json", "json"),
        ("post", "form"),
        ("route", "path"),
    ] {
        let marker = format!("request()->{method}(");
        for name in marker_quoted_arguments(method_text, &marker) {
            if !name.is_empty() && name.len() <= 256 {
                parameters.push(route_parameter(&name, location));
            }
        }
    }

    let has_json = parameters
        .iter()
        .any(|parameter| parameter.location == "json");
    let has_form = parameters
        .iter()
        .any(|parameter| parameter.location == "form");
    let validation_location = match (has_json, has_form) {
        (true, false) => "json",
        (false, true) => "form",
        _ => "body",
    };

    let mut validation_fields = Vec::new();
    for variable in &request_variables {
        let marker = format!("${variable}->validate(");
        validation_fields.extend(php_static_short_array_keys_after(method_text, &marker));
    }
    validation_fields.extend(php_static_short_array_keys_after(
        method_text,
        "request()->validate(",
    ));
    validation_fields.sort();
    validation_fields.dedup();
    for name in validation_fields {
        parameters.push(route_parameter(&name, validation_location));
    }
    parameters
}
fn laravel_request_variables(method_text: &str) -> Vec<String> {
    let Some(function_index) = method_text.find("function") else {
        return Vec::new();
    };
    let Some(relative_open) = method_text[function_index..].find('(') else {
        return Vec::new();
    };
    let open = function_index + relative_open;
    let mut depth = 0usize;
    let mut close = None;
    for (offset, character) in method_text[open..].char_indices() {
        match character {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    close = Some(open + offset);
                    break;
                }
            }
            _ => {}
        }
    }
    let Some(close) = close else {
        return Vec::new();
    };

    let mut variables = Vec::new();
    for parameter in method_text[open + 1..close].split(',') {
        let parameter = parameter.trim();
        let Some(dollar) = parameter.rfind('$') else {
            continue;
        };
        let variable = parameter[dollar + 1..]
            .split(|character: char| !(character == '_' || character.is_ascii_alphanumeric()))
            .next()
            .unwrap_or("")
            .trim();
        if !is_identifier(variable) {
            continue;
        }
        let type_text = parameter[..dollar].trim();
        let request_typed = type_text
            .split(|character: char| !(character == '_' || character.is_ascii_alphanumeric()))
            .any(|token| token == "Request" || token.ends_with("Request"));
        if variable == "request" || request_typed {
            variables.push(variable.to_string());
        }
    }
    variables.sort();
    variables.dedup();
    variables
}
fn laravel_effective_resource_parameter(call_text: &str, path: &str) -> Option<String> {
    let default = laravel_resource_parameter(path)?;
    if !call_text.contains("->parameters(") {
        return Some(default);
    }

    let mappings = laravel_static_resource_parameter_map(call_text)?;
    let resource = path
        .trim_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or("")
        .trim();
    if resource.is_empty() {
        return None;
    }
    Some(mappings.get(resource).cloned().unwrap_or(default))
}

fn laravel_static_resource_parameter_map(call_text: &str) -> Option<BTreeMap<String, String>> {
    let marker = "->parameters(";
    let index = call_text.find(marker)?;
    let tail = &call_text[index + marker.len()..];
    let open = tail.find('[')?;
    let content = &tail[open + 1..];
    let close = content.find(']')?;
    let content = &content[..close];

    let mut mappings = BTreeMap::new();
    for item in content.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let (key, value) = item.split_once("=>")?;
        let key = php_exact_quoted_string(key.trim())?;
        let value = php_exact_quoted_string(value.trim())?;
        if key.is_empty() || !is_identifier(&value) {
            return None;
        }
        mappings.insert(key, value);
    }
    Some(mappings)
}

fn php_exact_quoted_string(value: &str) -> Option<String> {
    let value = value.trim();
    if value.len() < 2 {
        return None;
    }
    let quote = value.chars().next()?;
    if !matches!(quote, '\'' | '"') || !value.ends_with(quote) {
        return None;
    }
    let inner = &value[quote.len_utf8()..value.len() - quote.len_utf8()];
    if inner.contains(quote) {
        return None;
    }
    Some(inner.to_string())
}

fn laravel_resource_parameter(path: &str) -> Option<String> {
    let segment = path.trim_matches('/').rsplit('/').next()?.trim();
    if segment.is_empty() || segment.starts_with('{') {
        return None;
    }
    let mut name = segment.replace('-', "_");
    if let Some(stem) = name.strip_suffix("ies") {
        name = format!("{stem}y");
    } else if name.ends_with('s') && name.len() > 1 {
        name.pop();
    }
    if is_identifier(&name) {
        Some(name)
    } else {
        None
    }
}

fn laravel_ancestor_prefix(source: &str, node: Node<'_>) -> Option<String> {
    let mut prefixes = Vec::new();
    let mut current = node.parent();
    while let Some(parent) = current {
        let Some(value) = text(source, parent) else {
            current = parent.parent();
            continue;
        };
        if parent.kind().contains("call")
            && (value.contains("->group(") || value.contains("Route::group("))
        {
            if let Some(prefix) = laravel_chain_prefix(value) {
                prefixes.push(prefix);
            }
        }
        current = parent.parent();
    }
    if prefixes.is_empty() {
        return None;
    }
    prefixes.reverse();
    let mut combined = String::new();
    for prefix in prefixes {
        let next = if combined.is_empty() {
            combine_paths(None, &prefix)
        } else {
            combine_paths(Some(combined.as_str()), &prefix)
        };
        combined = next;
    }
    Some(combined)
}

fn laravel_chain_prefix(value: &str) -> Option<String> {
    // Only inspect this group's own chain head (`Route::prefix('api')->...->group(`),
    // never the closure body, which may contain nested groups with their own prefixes.
    if let Some(group_index) = value.find("->group(") {
        let head = &value[..group_index];
        for marker in ["::prefix(", "->prefix("] {
            if let Some(index) = head.find(marker) {
                return first_quoted_string(&head[index + marker.len()..])
                    .map(|prefix| normalize_path(&prefix));
            }
        }
        return None;
    }
    if value.contains("Route::group(") {
        let head_end = ["function", "fn(", "fn ("]
            .iter()
            .filter_map(|marker| value.find(marker))
            .min()
            .unwrap_or(value.len());
        let compact = value[..head_end].split_whitespace().collect::<String>();
        for quote in ['\'', '"'] {
            let marker = format!("{quote}prefix{quote}=>{quote}");
            if let Some(index) = compact.find(&marker) {
                let tail = &compact[index + marker.len()..];
                let end = tail.find(quote)?;
                return Some(normalize_path(&tail[..end]));
            }
        }
    }
    None
}

fn extract_go_routes(
    source: &str,
    root: Node<'_>,
) -> (
    Vec<IndexedRoute>,
    Vec<IndexedRouteMount>,
    Vec<IndexedHandlerInput>,
) {
    let Some(framework) = detect_go_route_framework(source) else {
        return (Vec::new(), Vec::new(), Vec::new());
    };

    let handlers = go_handlers(source, root);
    let json_models = go_tagged_models(source, root, "json");
    let query_models = go_tagged_models(source, root, "form");
    let header_models = go_tagged_models(source, root, "header");
    let path_models = go_tagged_models(source, root, "uri");
    let handler_inputs = go_handler_inputs(
        source,
        &handlers,
        framework,
        &json_models,
        &query_models,
        &header_models,
        &path_models,
    );
    let handler_parameters: BTreeMap<String, Vec<IndexedRouteParameter>> = handler_inputs
        .iter()
        .map(|input| (input.handler_name.clone(), input.parameters.clone()))
        .collect();
    let (prefixes, mounts) = go_group_prefixes(source, root, framework);
    let mut routes = Vec::new();

    walk(root, &mut |node| {
        if node.kind() != "call_expression" {
            return;
        }
        let Some(value) = text(source, node).map(str::trim) else {
            return;
        };
        let Some(open) = value.find('(') else {
            return;
        };
        let callee = value[..open].trim();
        let Some((router, method_raw)) = callee.rsplit_once('.') else {
            return;
        };
        let router = router.trim();
        if !is_identifier(router) {
            return;
        }

        let method_lower = method_raw.trim().to_ascii_lowercase();
        let quoted = quoted_strings(&value[open + 1..]);
        let (http_method, path) = if framework == "go-stdlib" {
            if !matches!(method_lower.as_str(), "handle" | "handlefunc") {
                return;
            }
            let Some(pattern) = quoted.first() else {
                return;
            };
            let Some((method, path)) = parse_go_stdlib_method_pattern(pattern) else {
                return;
            };
            (method, path)
        } else if HTTP_METHODS.contains(&method_lower.as_str()) {
            let Some(path) = quoted.first() else {
                return;
            };
            (method_lower.to_ascii_uppercase(), path.clone())
        } else if matches!(method_lower.as_str(), "handle" | "add") {
            if quoted.len() < 2 {
                return;
            }
            let candidate = quoted[0].to_ascii_lowercase();
            if !HTTP_METHODS.contains(&candidate.as_str()) {
                return;
            }
            (candidate.to_ascii_uppercase(), quoted[1].clone())
        } else {
            return;
        };

        let handler_name = go_route_handler_reference(value);
        let router_prefix = prefixes.get(router).cloned().unwrap_or_default();
        let full_path = combine_paths(
            (!router_prefix.is_empty()).then_some(router_prefix.as_str()),
            &path,
        );
        let mut parameters = path_parameters(&full_path);
        if let Some(name) = handler_name.as_ref() {
            if let Some(handler) = handler_parameters.get(name) {
                parameters.extend(handler.iter().cloned());
            }
        }
        normalize_parameters(&mut parameters);
        let request_content_type = if parameters.iter().any(|value| value.location == "json") {
            Some("application/json".to_string())
        } else if parameters.iter().any(|value| value.location == "form") {
            Some("application/x-www-form-urlencoded".to_string())
        } else {
            None
        };
        let start = node.start_position();
        let end = node.end_position();
        routes.push(IndexedRoute {
            framework: framework.to_string(),
            router_name: router.to_string(),
            router_prefix,
            http_method,
            path_template: full_path,
            handler_name,
            parameters,
            request_content_type,
            start_line: start.row + 1,
            end_line: end.row + 1,
        });
    });

    (routes, mounts, handler_inputs)
}

// ---- Stage 6: annotation / decorator route frameworks ----

/// The annotation / decorator source texts attached to a class or method
/// declaration — collected from the node's own children (Java `modifiers`,
/// TypeScript `decorator` children) and from preceding `decorator`/`annotation`
/// siblings (TypeScript attaches class decorators as siblings in some grammars).
fn leading_annotations(source: &str, node: Node<'_>) -> Vec<String> {
    let mut out = Vec::new();
    collect_node_annotations(source, node, &mut out);
    // A `@Controller(...) export class ...` wraps the declaration in an
    // `export_statement`, so the class decorators are children of the parent (or
    // precede it) rather than adjacent to the declaration itself.
    if let Some(parent) = node.parent() {
        if parent.kind() == "export_statement" {
            collect_node_annotations(source, parent, &mut out);
        }
    }
    out.dedup();
    out
}

/// Collect `decorator`/`annotation` texts that are children of `node` (including
/// Java `modifiers`) or immediately precede it as siblings.
fn collect_node_annotations(source: &str, node: Node<'_>, out: &mut Vec<String>) {
    for child in named_children(node) {
        match child.kind() {
            "annotation" | "marker_annotation" | "decorator" => {
                if let Some(t) = text(source, child) {
                    out.push(t.trim().to_string());
                }
            }
            // C# attributes: `[HttpGet("{id}")]` → one `attribute_list` holding
            // one or more `attribute` nodes. Collect each inner attribute.
            "attribute_list" => {
                for gc in named_children(child) {
                    if gc.kind() == "attribute" {
                        if let Some(t) = text(source, gc) {
                            out.push(t.trim().to_string());
                        }
                    }
                }
            }
            "modifiers" => {
                for gc in named_children(child) {
                    if matches!(gc.kind(), "annotation" | "marker_annotation") {
                        if let Some(t) = text(source, gc) {
                            out.push(t.trim().to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    let mut sibling = node.prev_sibling();
    while let Some(prev) = sibling {
        match prev.kind() {
            "decorator" | "annotation" | "marker_annotation" => {
                if let Some(t) = text(source, prev) {
                    out.push(t.trim().to_string());
                }
            }
            "attribute_list" => {
                for gc in named_children(prev) {
                    if gc.kind() == "attribute" {
                        if let Some(t) = text(source, gc) {
                            out.push(t.trim().to_string());
                        }
                    }
                }
            }
            _ => break,
        }
        sibling = prev.prev_sibling();
    }
}

/// The bare annotation / decorator name (`@a.b.Get(...)` → `Get`).
fn annotation_name(annotation: &str) -> &str {
    let without_at = annotation.trim().trim_start_matches('@').trim();
    let head = without_at
        .split(['(', ' ', '\n', '\t', '{'])
        .next()
        .unwrap_or("");
    head.rsplit('.').next().unwrap_or(head)
}

/// The enclosing class range that contains `method_start`, with its prefix.
fn enclosing_prefix(
    classes: &[(usize, usize, String, String)],
    method_start: usize,
) -> (String, String) {
    classes
        .iter()
        .filter(|(start, end, _, _)| *start <= method_start && method_start < *end)
        .min_by_key(|(start, end, _, _)| end - start)
        .map(|(_, _, name, prefix)| (name.clone(), prefix.clone()))
        .unwrap_or_default()
}

/// Map a Spring mapping annotation to `(http_method, path)`. A method-level
/// `@RequestMapping` without an explicit `method=` defaults to GET (documented).
fn spring_mapping(annotation: &str) -> Option<(String, String)> {
    let path = quoted_strings(annotation)
        .into_iter()
        .next()
        .unwrap_or_default();
    let method = match annotation_name(annotation) {
        "GetMapping" => "GET",
        "PostMapping" => "POST",
        "PutMapping" => "PUT",
        "DeleteMapping" => "DELETE",
        "PatchMapping" => "PATCH",
        "RequestMapping" => {
            let upper = annotation.to_ascii_uppercase();
            ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
                .into_iter()
                .find(|m| upper.contains(&format!("REQUESTMETHOD.{m}")))
                .unwrap_or("GET")
        }
        _ => return None,
    };
    Some((method.to_string(), path))
}

/// Spring Boot (`@RestController`/`@Controller` + `@*Mapping`) route extraction.
fn extract_spring_routes(
    source: &str,
    root: Node<'_>,
) -> (Vec<IndexedRoute>, Vec<IndexedHandlerInput>) {
    if !source.contains("Mapping") && !source.contains("Controller") {
        return (Vec::new(), Vec::new());
    }
    // Class ranges with their controller prefix (@RequestMapping on the class).
    let mut classes: Vec<(usize, usize, String, String)> = Vec::new();
    walk(root, &mut |node| {
        if node.kind() != "class_declaration" {
            return;
        }
        let annotations = leading_annotations(source, node);
        let is_controller = annotations
            .iter()
            .any(|a| matches!(annotation_name(a), "RestController" | "Controller"));
        if !is_controller {
            return;
        }
        let name = node
            .child_by_field_name("name")
            .and_then(|n| text(source, n))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let prefix = annotations
            .iter()
            .find(|a| annotation_name(a) == "RequestMapping")
            .and_then(|a| quoted_strings(a).into_iter().next())
            .unwrap_or_default();
        classes.push((node.start_byte(), node.end_byte(), name, prefix));
    });
    if classes.is_empty() {
        return (Vec::new(), Vec::new());
    }

    let mut routes = Vec::new();
    walk(root, &mut |node| {
        if node.kind() != "method_declaration" {
            return;
        }
        let annotations = leading_annotations(source, node);
        let Some((http_method, path)) = annotations.iter().find_map(|a| spring_mapping(a)) else {
            return;
        };
        let handler_name = node
            .child_by_field_name("name")
            .and_then(|n| text(source, n))
            .map(|s| s.trim().to_string());
        let (class_name, class_prefix) = enclosing_prefix(&classes, node.start_byte());
        let full_path = combine_paths(
            (!class_prefix.is_empty()).then_some(class_prefix.as_str()),
            &path,
        );
        let mut parameters = path_parameters(&full_path);
        normalize_parameters(&mut parameters);
        let start = node.start_position();
        let end = node.end_position();
        routes.push(IndexedRoute {
            framework: "spring".to_string(),
            router_name: class_name,
            router_prefix: class_prefix,
            http_method,
            path_template: full_path,
            handler_name,
            parameters,
            request_content_type: None,
            start_line: start.row + 1,
            end_line: end.row + 1,
        });
    });
    (routes, Vec::new())
}

/// Map a NestJS method decorator to `(http_method, path)`.
fn nest_mapping(decorator: &str) -> Option<(String, String)> {
    let method = match annotation_name(decorator) {
        "Get" => "GET",
        "Post" => "POST",
        "Put" => "PUT",
        "Delete" => "DELETE",
        "Patch" => "PATCH",
        "Options" => "OPTIONS",
        "Head" => "HEAD",
        "All" => "GET",
        _ => return None,
    };
    let path = quoted_strings(decorator)
        .into_iter()
        .next()
        .unwrap_or_default();
    Some((method.to_string(), path))
}

/// NestJS (`@Controller('prefix')` + `@Get`/`@Post`/…) route extraction.
fn extract_nestjs_routes(source: &str, root: Node<'_>) -> Vec<IndexedRoute> {
    if !source.contains("@Controller") {
        return Vec::new();
    }
    let mut classes: Vec<(usize, usize, String, String)> = Vec::new();
    walk(root, &mut |node| {
        if node.kind() != "class_declaration" {
            return;
        }
        let annotations = leading_annotations(source, node);
        if !annotations
            .iter()
            .any(|a| annotation_name(a) == "Controller")
        {
            return;
        }
        let name = node
            .child_by_field_name("name")
            .and_then(|n| text(source, n))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let prefix = annotations
            .iter()
            .find(|a| annotation_name(a) == "Controller")
            .and_then(|a| quoted_strings(a).into_iter().next())
            .unwrap_or_default();
        classes.push((node.start_byte(), node.end_byte(), name, prefix));
    });
    if classes.is_empty() {
        return Vec::new();
    }

    let mut routes = Vec::new();
    walk(root, &mut |node| {
        if node.kind() != "method_definition" {
            return;
        }
        let annotations = leading_annotations(source, node);
        let Some((http_method, path)) = annotations.iter().find_map(|a| nest_mapping(a)) else {
            return;
        };
        let handler_name = node
            .child_by_field_name("name")
            .and_then(|n| text(source, n))
            .map(|s| s.trim().to_string());
        let (class_name, class_prefix) = enclosing_prefix(&classes, node.start_byte());
        let full_path = combine_paths(
            (!class_prefix.is_empty()).then_some(class_prefix.as_str()),
            &path,
        );
        let mut parameters = path_parameters(&full_path);
        normalize_parameters(&mut parameters);
        let start = node.start_position();
        let end = node.end_position();
        routes.push(IndexedRoute {
            framework: "nestjs".to_string(),
            router_name: class_name,
            router_prefix: class_prefix,
            http_method,
            path_template: full_path,
            handler_name,
            parameters,
            request_content_type: None,
            start_line: start.row + 1,
            end_line: end.row + 1,
        });
    });
    routes
}

// ---- Stage 7: ASP.NET Core (C#) ----

/// The ASP.NET `[controller]` route token for a class — its name without the
/// `Controller` suffix, lowercased (the convention ASP.NET generates).
fn aspnet_controller_token(class_name: &str) -> String {
    class_name
        .strip_suffix("Controller")
        .unwrap_or(class_name)
        .to_ascii_lowercase()
}

/// Substitute the `[controller]` / `[action]` route tokens.
fn aspnet_substitute(path: &str, controller: &str, action: &str) -> String {
    path.replace("[controller]", controller)
        .replace("[action]", &action.to_ascii_lowercase())
}

/// Map an ASP.NET HTTP-verb attribute to `(http_method, path)`.
fn aspnet_mapping(attribute: &str) -> Option<(String, String)> {
    let method = match annotation_name(attribute) {
        "HttpGet" => "GET",
        "HttpPost" => "POST",
        "HttpPut" => "PUT",
        "HttpDelete" => "DELETE",
        "HttpPatch" => "PATCH",
        "HttpHead" => "HEAD",
        "HttpOptions" => "OPTIONS",
        _ => return None,
    };
    let path = quoted_strings(attribute)
        .into_iter()
        .next()
        .unwrap_or_default();
    Some((method.to_string(), path))
}

/// ASP.NET Core route extraction: attribute-routed controllers and minimal-API
/// `app.MapGet(...)` endpoints.
fn extract_aspnet_routes(
    source: &str,
    root: Node<'_>,
) -> (Vec<IndexedRoute>, Vec<IndexedHandlerInput>) {
    let mut routes = Vec::new();

    // Controllers: `[Route("api/[controller]")]` + `[HttpGet("{id}")]` methods.
    // (class_byte_start, class_byte_end, name, route_template_raw)
    let mut classes: Vec<(usize, usize, String, String)> = Vec::new();
    walk(root, &mut |node| {
        if node.kind() != "class_declaration" {
            return;
        }
        let name = node
            .child_by_field_name("name")
            .and_then(|n| text(source, n))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let annotations = leading_annotations(source, node);
        let is_controller = name.ends_with("Controller")
            || annotations
                .iter()
                .any(|a| matches!(annotation_name(a), "ApiController" | "Controller"));
        if !is_controller {
            return;
        }
        let route_template = annotations
            .iter()
            .find(|a| annotation_name(a) == "Route")
            .and_then(|a| quoted_strings(a).into_iter().next())
            .unwrap_or_default();
        classes.push((node.start_byte(), node.end_byte(), name, route_template));
    });

    walk(root, &mut |node| {
        if node.kind() != "method_declaration" {
            return;
        }
        let Some((idx, (_, _, class_name, class_route))) = classes
            .iter()
            .enumerate()
            .filter(|(_, (s, e, _, _))| *s <= node.start_byte() && node.start_byte() < *e)
            .min_by_key(|(_, (s, e, _, _))| e - s)
        else {
            return;
        };
        let _ = idx;
        let annotations = leading_annotations(source, node);
        let Some((http_method, method_path)) = annotations.iter().find_map(|a| aspnet_mapping(a))
        else {
            return;
        };
        let handler_name = node
            .child_by_field_name("name")
            .and_then(|n| text(source, n))
            .map(|s| s.trim().to_string());
        let action = handler_name.clone().unwrap_or_default();
        let controller_token = aspnet_controller_token(class_name);
        let class_prefix = aspnet_substitute(class_route, &controller_token, &action);
        let method_path = aspnet_substitute(&method_path, &controller_token, &action);
        let full_path = combine_paths(
            (!class_prefix.is_empty()).then_some(class_prefix.as_str()),
            &method_path,
        );
        let mut parameters = path_parameters(&full_path);
        normalize_parameters(&mut parameters);
        let start = node.start_position();
        let end = node.end_position();
        routes.push(IndexedRoute {
            framework: "aspnet".to_string(),
            router_name: class_name.clone(),
            router_prefix: class_prefix,
            http_method,
            path_template: full_path,
            handler_name,
            parameters,
            request_content_type: None,
            start_line: start.row + 1,
            end_line: end.row + 1,
        });
    });

    // Minimal APIs: `app.MapGet("/path", handler)`.
    if source.contains(".Map") {
        walk(root, &mut |node| {
            if node.kind() != "invocation_expression" {
                return;
            }
            let Some(value) = text(source, node) else {
                return;
            };
            let Some(open) = value.find('(') else { return };
            let callee = value[..open].trim();
            let Some((_, method_raw)) = callee.rsplit_once('.') else {
                return;
            };
            let http_method = match method_raw.trim() {
                "MapGet" => "GET",
                "MapPost" => "POST",
                "MapPut" => "PUT",
                "MapDelete" => "DELETE",
                "MapPatch" => "PATCH",
                _ => return,
            };
            let Some(path) = quoted_strings(&value[open + 1..]).into_iter().next() else {
                return;
            };
            let mut parameters = path_parameters(&path);
            normalize_parameters(&mut parameters);
            let start = node.start_position();
            let end = node.end_position();
            routes.push(IndexedRoute {
                framework: "aspnet".to_string(),
                router_name: "MinimalApi".to_string(),
                router_prefix: String::new(),
                http_method: http_method.to_string(),
                path_template: normalize_path(&path),
                handler_name: None,
                parameters,
                request_content_type: None,
                start_line: start.row + 1,
                end_line: end.row + 1,
            });
        });
    }

    (routes, Vec::new())
}

// ---- Stage 7: Ruby on Rails (routes.rb) ----

/// The leading method name of a Ruby call/command (`resources :users` →
/// `resources`).
fn ruby_call_method(value: &str) -> &str {
    let trimmed = value.trim_start();
    let end = trimmed
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(trimmed.len());
    &trimmed[..end]
}

/// The first `:symbol` in a Ruby expression head.
fn ruby_first_symbol(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b':'
            && i + 1 < bytes.len()
            && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
        {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            return Some(value[start..end].to_string());
        }
        i += 1;
    }
    None
}

/// The seven standard RESTful routes for `resources :name` as
/// `(method, path_suffix, action)` relative to the collection base.
fn rails_resource_routes(name: &str) -> Vec<(&'static str, String, &'static str)> {
    vec![
        ("GET", format!("/{name}"), "index"),
        ("POST", format!("/{name}"), "create"),
        ("GET", format!("/{name}/new"), "new"),
        ("GET", format!("/{name}/:id/edit"), "edit"),
        ("GET", format!("/{name}/:id"), "show"),
        ("PATCH", format!("/{name}/:id"), "update"),
        ("PUT", format!("/{name}/:id"), "update"),
        ("DELETE", format!("/{name}/:id"), "destroy"),
    ]
}

/// Ruby on Rails route extraction from a `routes.rb` DSL. Handles `resources`,
/// `resource`, the HTTP-verb helpers, `root`, and `namespace`/`scope` prefix
/// nesting (by block byte-range containment).
fn extract_rails_routes(
    source: &str,
    root: Node<'_>,
) -> (Vec<IndexedRoute>, Vec<IndexedHandlerInput>) {
    if !source.contains("routes.draw") && !source.contains(".routes") {
        return (Vec::new(), Vec::new());
    }
    // Namespace/scope prefix blocks: (start_byte, end_byte, prefix).
    let mut blocks: Vec<(usize, usize, String)> = Vec::new();
    walk(root, &mut |node| {
        if node.kind() != "call" {
            return;
        }
        let Some(value) = text(source, node) else {
            return;
        };
        let head = value.split(" do").next().unwrap_or(value);
        let prefix = match ruby_call_method(value) {
            "namespace" => ruby_first_symbol(head).map(|s| format!("/{s}")),
            "scope" => quoted_strings(head)
                .into_iter()
                .find(|s| s.starts_with('/'))
                .or_else(|| ruby_first_symbol(head).map(|s| format!("/{s}"))),
            _ => None,
        };
        if let Some(prefix) = prefix {
            blocks.push((node.start_byte(), node.end_byte(), prefix));
        }
    });
    let enclosing_prefix = |start: usize, own_end: usize| -> String {
        let mut applicable: Vec<&(usize, usize, String)> = blocks
            .iter()
            .filter(|(s, e, _)| *s <= start && own_end <= *e && !(*s == start && *e == own_end))
            .collect();
        applicable.sort_by_key(|(s, e, _)| (*s, std::cmp::Reverse(*e)));
        let mut combined = String::new();
        for (_, _, prefix) in applicable {
            combined = combine_paths((!combined.is_empty()).then_some(combined.as_str()), prefix);
        }
        combined
    };

    let mut routes = Vec::new();
    let mut push = |method: &str, path: String, handler: Option<String>, node: Node<'_>| {
        let full = normalize_path(&path);
        let mut parameters = path_parameters(&full);
        normalize_parameters(&mut parameters);
        let start = node.start_position();
        let end = node.end_position();
        routes.push(IndexedRoute {
            framework: "rails".to_string(),
            router_name: handler
                .as_deref()
                .and_then(|h| h.split('#').next())
                .unwrap_or("")
                .to_string(),
            router_prefix: String::new(),
            http_method: method.to_string(),
            path_template: full,
            handler_name: handler,
            parameters,
            request_content_type: None,
            start_line: start.row + 1,
            end_line: end.row + 1,
        });
    };

    walk(root, &mut |node| {
        if node.kind() != "call" {
            return;
        }
        let Some(value) = text(source, node) else {
            return;
        };
        let method = ruby_call_method(value);
        let verb = method.to_ascii_uppercase();
        let prefix = enclosing_prefix(node.start_byte(), node.end_byte());
        match method {
            "resources" | "resource" => {
                let Some(name) = ruby_first_symbol(value.split(" do").next().unwrap_or(value))
                else {
                    return;
                };
                let singular = method == "resource";
                for (m, suffix, action) in rails_resource_routes(&name) {
                    // A singular `resource` has no index action and no :id segment.
                    if singular && action == "index" {
                        continue;
                    }
                    let suffix = if singular {
                        suffix.replace("/:id", "")
                    } else {
                        suffix
                    };
                    let path =
                        combine_paths((!prefix.is_empty()).then_some(prefix.as_str()), &suffix);
                    push(m, path, Some(format!("{name}#{action}")), node);
                }
            }
            "get" | "post" | "put" | "patch" | "delete" => {
                let head = value.lines().next().unwrap_or(value);
                let strings = quoted_strings(head);
                let Some(path) = strings.first().cloned() else {
                    return;
                };
                if path.contains('#') {
                    return; // this was a `to:`/mapping string, not a path
                }
                let handler = strings.iter().find(|s| s.contains('#')).cloned();
                let path = combine_paths((!prefix.is_empty()).then_some(prefix.as_str()), &path);
                push(&verb, path, handler, node);
            }
            "root" => {
                let handler = quoted_strings(value).into_iter().find(|s| s.contains('#'));
                let path = combine_paths((!prefix.is_empty()).then_some(prefix.as_str()), "/");
                push("GET", path, handler, node);
            }
            _ => {}
        }
    });

    (routes, Vec::new())
}

fn go_handlers<'a>(source: &str, root: Node<'a>) -> BTreeMap<String, Node<'a>> {
    let mut handlers = BTreeMap::new();
    walk(root, &mut |node| {
        if node.kind() != "function_declaration" {
            return;
        }
        let Some(name) = node
            .child_by_field_name("name")
            .and_then(|value| text(source, value))
            .map(str::trim)
        else {
            return;
        };
        if is_identifier(name) {
            handlers.insert(name.to_string(), node);
        }
    });
    handlers
}

fn go_handler_inputs(
    source: &str,
    handlers: &BTreeMap<String, Node<'_>>,
    framework: &str,
    json_models: &BTreeMap<String, Vec<String>>,
    query_models: &BTreeMap<String, Vec<String>>,
    header_models: &BTreeMap<String, Vec<String>>,
    path_models: &BTreeMap<String, Vec<String>>,
) -> Vec<IndexedHandlerInput> {
    let mut output = Vec::new();
    for (name, node) in handlers {
        let Some(body) = text(source, *node) else {
            continue;
        };
        let mut parameters = go_handler_parameters(
            body,
            framework,
            json_models,
            query_models,
            header_models,
            path_models,
        );
        normalize_parameters(&mut parameters);
        if parameters.is_empty() {
            continue;
        }
        let start = node.start_position();
        let end = node.end_position();
        output.push(IndexedHandlerInput {
            handler_name: name.clone(),
            parameters,
            start_line: start.row + 1,
            end_line: end.row + 1,
        });
    }
    output
}

fn go_handler_parameters(
    body: &str,
    framework: &str,
    json_models: &BTreeMap<String, Vec<String>>,
    query_models: &BTreeMap<String, Vec<String>>,
    header_models: &BTreeMap<String, Vec<String>>,
    path_models: &BTreeMap<String, Vec<String>>,
) -> Vec<IndexedRouteParameter> {
    let mut parameters = Vec::new();
    let mut collect = |markers: &[&str], location: &str| {
        for marker in markers {
            for name in marker_quoted_arguments(body, marker) {
                if !name.is_empty() && name.len() <= 256 {
                    parameters.push(route_parameter(&name, location));
                }
            }
        }
    };

    match framework {
        "gin" => {
            collect(&[".Query(", ".DefaultQuery("], "query");
            collect(&[".Param("], "path");
            collect(&[".PostForm(", ".DefaultPostForm("], "form");
            collect(&[".GetHeader("], "header");
        }
        "echo" => {
            collect(&[".QueryParam("], "query");
            collect(&[".Param("], "path");
            collect(&[".FormValue("], "form");
            collect(&[".Header.Get("], "header");
        }
        "chi" => {
            collect(&["chi.URLParam("], "path");
            collect(&[".URL.Query().Get("], "query");
            collect(&[".FormValue("], "form");
            collect(&[".Header.Get("], "header");
        }
        "go-stdlib" => {
            collect(&[".PathValue("], "path");
            collect(&[".URL.Query().Get("], "query");
            collect(&[".FormValue("], "form");
            collect(&[".Header.Get("], "header");
        }
        _ => {}
    }

    if let Some(model) = go_explicit_json_binding_model(body) {
        if let Some(fields) = json_models.get(&model) {
            for field in fields {
                parameters.push(route_parameter(field, "json"));
            }
        }
    }
    for (markers, location, models) in [
        (
            &[".ShouldBindQuery(", ".BindQuery("][..],
            "query",
            query_models,
        ),
        (
            &[".ShouldBindHeader(", ".BindHeader("][..],
            "header",
            header_models,
        ),
        (&[".ShouldBindUri(", ".BindUri("][..], "path", path_models),
    ] {
        if let Some(model) = go_explicit_binding_model(body, markers) {
            if let Some(fields) = models.get(&model) {
                for field in fields {
                    parameters.push(route_parameter(field, location));
                }
            }
        }
    }
    parameters
}

fn go_tagged_models(source: &str, root: Node<'_>, tag_name: &str) -> BTreeMap<String, Vec<String>> {
    let mut own_fields = BTreeMap::<String, Vec<String>>::new();
    let mut embedded_types = BTreeMap::<String, Vec<String>>::new();

    walk(root, &mut |node| {
        if node.kind() != "type_spec" {
            return;
        }
        let Some(name) = node
            .child_by_field_name("name")
            .and_then(|value| text(source, value))
            .map(str::trim)
        else {
            return;
        };
        if !is_identifier(name) {
            return;
        }
        let Some(raw) = text(source, node) else {
            return;
        };
        if !raw.contains("struct") || !raw.contains('{') {
            return;
        }
        own_fields.insert(name.to_string(), go_struct_tag_fields(raw, tag_name));
        if tag_name == "json" {
            embedded_types.insert(name.to_string(), go_json_untagged_embedded_types(raw));
        }
    });

    if tag_name != "json" {
        return own_fields
            .into_iter()
            .filter(|(_, fields)| !fields.is_empty())
            .collect();
    }

    let names: Vec<String> = own_fields.keys().cloned().collect();
    let mut resolved = BTreeMap::<String, Vec<String>>::new();
    for _ in 0..names.len().max(1) {
        let mut changed = false;
        for name in &names {
            if resolved.contains_key(name) {
                continue;
            }
            let local_embeds: Vec<&String> = embedded_types
                .get(name)
                .into_iter()
                .flatten()
                .filter(|target| own_fields.contains_key(*target))
                .collect();
            if !local_embeds
                .iter()
                .all(|target| resolved.contains_key(*target))
            {
                continue;
            }

            let mut fields = own_fields.get(name).cloned().unwrap_or_default();
            for target in local_embeds {
                if let Some(target_fields) = resolved.get(target) {
                    fields.extend(target_fields.iter().cloned());
                }
            }
            fields.sort();
            fields.dedup();
            fields.truncate(256);
            resolved.insert(name.clone(), fields);
            changed = true;
        }
        if !changed {
            break;
        }
    }

    // Unknown or cyclic embeddings preserve only the struct's own static fields.
    for name in names {
        if resolved.contains_key(&name) {
            continue;
        }
        let mut fields = own_fields.remove(&name).unwrap_or_default();
        fields.sort();
        fields.dedup();
        fields.truncate(256);
        resolved.insert(name, fields);
    }

    resolved
}

fn go_json_untagged_embedded_types(raw: &str) -> Vec<String> {
    let Some(open) = raw.find('{') else {
        return Vec::new();
    };
    let Some(close) = raw.rfind('}') else {
        return Vec::new();
    };
    if close <= open {
        return Vec::new();
    }

    let mut embedded = Vec::new();
    for line in raw[open + 1..close].lines() {
        let line = line.split("//").next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('}') || line.contains(char::from(96)) {
            continue;
        }

        let declaration = line.trim_end_matches(',').trim();
        if declaration.chars().any(char::is_whitespace) {
            continue;
        }
        let candidate = declaration.trim_start_matches('*').trim();
        if !is_identifier(candidate)
            || !candidate
                .chars()
                .next()
                .is_some_and(|character| character.is_ascii_uppercase())
        {
            continue;
        }
        embedded.push(candidate.to_string());
    }
    embedded.sort();
    embedded.dedup();
    embedded
}
fn go_struct_tag_fields(raw: &str, tag_name: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let Some(open) = raw.find('{') else {
        return fields;
    };
    let Some(close) = raw.rfind('}') else {
        return fields;
    };
    if close <= open {
        return fields;
    }

    for line in raw[open + 1..close].lines() {
        let line = line.split("//").next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('}') {
            continue;
        }

        let declaration = line.split('`').next().unwrap_or(line).trim();
        let mut tokens = declaration.split_whitespace();
        let Some(field_name) = tokens.next() else {
            continue;
        };
        if tokens.next().is_none()
            || !is_identifier(field_name)
            || !field_name
                .chars()
                .next()
                .is_some_and(|character| character.is_ascii_uppercase())
        {
            continue;
        }

        let external_name = go_struct_tag_name(line, tag_name)
            .or_else(|| (tag_name == "json").then(|| field_name.to_string()));
        let Some(external_name) = external_name else {
            continue;
        };
        if external_name == "-" || external_name.is_empty() || external_name.len() > 256 {
            continue;
        }
        fields.push(external_name);
    }

    fields.sort();
    fields.dedup();
    fields.truncate(256);
    fields
}

fn go_struct_tag_name(line: &str, tag_name: &str) -> Option<String> {
    let marker = format!("{tag_name}:\"");
    let index = line.find(&marker)?;
    let tail = &line[index + marker.len()..];
    let end = tail.find('"')?;
    let tag = &tail[..end];
    let name = tag.split(',').next().unwrap_or("").trim();
    if name == "-" {
        return Some("-".to_string());
    }
    if name.is_empty() {
        return None;
    }
    Some(name.to_string())
}

fn go_explicit_binding_model(body: &str, markers: &[&str]) -> Option<String> {
    let variables = go_handler_local_types(body);
    for marker in markers {
        if let Some(variable) = go_bound_variable(body, marker) {
            if let Some(model) = variables.get(&variable) {
                return Some(model.clone());
            }
        }
    }
    None
}

fn go_explicit_json_binding_model(body: &str) -> Option<String> {
    let variables = go_handler_local_types(body);
    for marker in [".ShouldBindJSON(", ".BindJSON("] {
        if let Some(variable) = go_bound_variable(body, marker) {
            if let Some(model) = variables.get(&variable) {
                return Some(model.clone());
            }
        }
    }

    if body.contains("json.NewDecoder") {
        if let Some(variable) = go_bound_variable(body, ".Decode(") {
            if let Some(model) = variables.get(&variable) {
                return Some(model.clone());
            }
        }
    }
    None
}

fn go_handler_local_types(body: &str) -> BTreeMap<String, String> {
    let mut variables = BTreeMap::new();
    for line in body.lines() {
        let trimmed = line.trim().trim_end_matches(';').trim();

        if let Some(rest) = trimmed.strip_prefix("var ") {
            let mut parts = rest.split_whitespace();
            let Some(variable) = parts.next() else {
                continue;
            };
            let Some(model) = parts.next() else {
                continue;
            };
            let model = model.trim_start_matches('*').trim();
            if is_identifier(variable) && is_identifier(model) {
                variables.insert(variable.to_string(), model.to_string());
            }
            continue;
        }

        let Some((left, right)) = trimmed.split_once(":=") else {
            continue;
        };
        let variable = left.trim();
        if !is_identifier(variable) {
            continue;
        }
        let right = right.trim().trim_start_matches('&');
        let model = if let Some(tail) = right.strip_prefix("new(") {
            tail.split(')').next().unwrap_or("").trim()
        } else {
            right.split(['{', '(']).next().unwrap_or("").trim()
        };
        if is_identifier(model) {
            variables.insert(variable.to_string(), model.to_string());
        }
    }
    variables
}

fn go_bound_variable(body: &str, marker: &str) -> Option<String> {
    let index = body.find(marker)?;
    let tail = &body[index + marker.len()..];
    let argument = tail
        .split([',', ')'])
        .next()
        .unwrap_or("")
        .trim()
        .trim_start_matches('&')
        .trim();
    if is_identifier(argument) {
        Some(argument.to_string())
    } else {
        None
    }
}

fn marker_quoted_arguments(value: &str, marker: &str) -> Vec<String> {
    let mut output = Vec::new();
    let mut offset = 0usize;
    while let Some(relative) = value[offset..].find(marker) {
        let start = offset + relative + marker.len();
        let tail = &value[start..];
        let arguments = bounded_call_arguments(tail);
        if let Some(argument) = first_quoted_string(arguments) {
            output.push(argument);
        }
        offset = start;
        if offset >= value.len() {
            break;
        }
    }
    output
}

fn bounded_call_arguments(value: &str) -> &str {
    let mut nested = 0usize;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (index, character) in value.char_indices() {
        if let Some(active_quote) = quote {
            if escaped {
                escaped = false;
                continue;
            }
            if character == '\\' {
                escaped = true;
                continue;
            }
            if character == active_quote {
                quote = None;
            }
            continue;
        }
        if matches!(character, '"' | '\'' | '`') {
            quote = Some(character);
            continue;
        }
        match character {
            '(' => nested += 1,
            ')' if nested == 0 => return &value[..index],
            ')' => nested = nested.saturating_sub(1),
            _ => {}
        }
    }
    value
}

fn go_route_handler_reference(value: &str) -> Option<String> {
    let close = value.rfind(')')?;
    let open = value.find('(')?;
    if close <= open {
        return None;
    }
    let arguments = &value[open + 1..close];
    let candidate = arguments.rsplit(',').next()?.trim();
    if is_identifier(candidate) {
        Some(candidate.to_string())
    } else {
        None
    }
}

fn detect_go_route_framework(source: &str) -> Option<&'static str> {
    if source.contains("github.com/gin-gonic/gin") {
        return Some("gin");
    }
    if source.contains("github.com/labstack/echo") {
        return Some("echo");
    }
    if source.contains("github.com/go-chi/chi") {
        return Some("chi");
    }
    if source.contains("\"net/http\"") {
        return Some("go-stdlib");
    }
    None
}

fn parse_go_stdlib_method_pattern(pattern: &str) -> Option<(String, String)> {
    let trimmed = pattern.trim();
    let split = trimmed.find(char::is_whitespace)?;
    let method = trimmed[..split].trim().to_ascii_lowercase();
    if !HTTP_METHODS.contains(&method.as_str()) {
        return None;
    }
    let path = trimmed[split..].trim();
    if !path.starts_with('/') || path.contains(char::is_whitespace) {
        return None;
    }
    Some((method.to_ascii_uppercase(), path.to_string()))
}

fn go_group_prefixes(
    source: &str,
    root: Node<'_>,
    framework: &str,
) -> (BTreeMap<String, String>, Vec<IndexedRouteMount>) {
    let mut declarations = Vec::<(String, String, String, usize, usize)>::new();
    walk(root, &mut |node| {
        if !matches!(node.kind(), "short_var_declaration" | "var_declaration") {
            return;
        }
        let Some(value) = text(source, node).map(str::trim) else {
            return;
        };
        let Some(group_index) = value.find(".Group(") else {
            return;
        };
        let left = value
            .split_once(":=")
            .or_else(|| value.split_once('='))
            .map(|(left, _)| left.trim())
            .unwrap_or("");
        if !is_identifier(left) {
            return;
        }
        let parent = value[..group_index]
            .rsplit_once(['=', ' '])
            .map(|(_, tail)| tail.trim())
            .unwrap_or(&value[..group_index])
            .trim();
        if !is_identifier(parent) {
            return;
        }
        let Some(prefix) = first_quoted_string(&value[group_index + ".Group(".len()..]) else {
            return;
        };
        let start = node.start_position();
        let end = node.end_position();
        declarations.push((
            left.to_string(),
            parent.to_string(),
            normalize_path(&prefix),
            start.row + 1,
            end.row + 1,
        ));
    });

    let mut prefixes = BTreeMap::new();
    let mut mounts = Vec::new();
    for _ in 0..declarations.len().max(1) {
        let mut changed = false;
        for (child, parent, prefix, start_line, end_line) in &declarations {
            let effective = combine_paths(prefixes.get(parent).map(String::as_str), prefix);
            if prefixes.get(child) != Some(&effective) {
                prefixes.insert(child.clone(), effective.clone());
                changed = true;
            }
            mounts.push(IndexedRouteMount {
                framework: framework.to_string(),
                parent_router: parent.clone(),
                mounted_binding: child.clone(),
                prefix: prefix.clone(),
                prefix_mode: "prepend".to_string(),
                start_line: *start_line,
                end_line: *end_line,
            });
        }
        if !changed {
            break;
        }
    }
    mounts.sort_by(|left, right| {
        (
            &left.parent_router,
            &left.mounted_binding,
            &left.prefix,
            left.start_line,
        )
            .cmp(&(
                &right.parent_router,
                &right.mounted_binding,
                &right.prefix,
                right.start_line,
            ))
    });
    mounts.dedup_by(|left, right| {
        left.framework == right.framework
            && left.parent_router == right.parent_router
            && left.mounted_binding == right.mounted_binding
            && left.prefix == right.prefix
            && left.start_line == right.start_line
    });

    (prefixes, mounts)
}

fn extract_rust_routes(
    source: &str,
    root: Node<'_>,
) -> (Vec<IndexedRoute>, Vec<IndexedHandlerInput>) {
    let handlers = rust_handlers(source, root);
    let models = rust_struct_models(source, root);
    let handler_inputs = rust_handler_inputs(source, &handlers, &models);
    let handler_parameters: BTreeMap<String, Vec<IndexedRouteParameter>> = handler_inputs
        .iter()
        .map(|input| (input.handler_name.clone(), input.parameters.clone()))
        .collect();
    let mut routes = Vec::new();

    let attribute_framework = if source.contains("actix_web") {
        Some("actix-web")
    } else if source.contains("rocket") {
        Some("rocket")
    } else {
        None
    };
    if let Some(framework) = attribute_framework {
        routes.extend(extract_rust_attribute_routes(
            source,
            framework,
            &handler_parameters,
        ));
    }

    if source.contains("axum") {
        walk(root, &mut |node| {
            if node.kind() != "call_expression" {
                return;
            }
            let Some(value) = text(source, node).map(str::trim) else {
                return;
            };
            let Some(route_index) = value.rfind(".route(") else {
                return;
            };
            let tail = &value[route_index + ".route(".len()..];
            let Some(path) = first_quoted_string(tail) else {
                return;
            };
            let methods = axum_methods(tail);
            if methods.is_empty() {
                return;
            }
            let handlers_by_method = axum_method_handlers(tail);
            let full_path = normalize_path(&path);
            let start = node.start_position();
            let end = node.end_position();
            for method in methods {
                let handler_name = handlers_by_method.get(&method).cloned();
                let mut parameters = path_parameters(&full_path);
                if let Some(name) = handler_name.as_ref() {
                    if let Some(handler) = handler_parameters.get(name) {
                        parameters.extend(handler.iter().cloned());
                    }
                }
                normalize_parameters(&mut parameters);
                routes.push(IndexedRoute {
                    framework: "axum".to_string(),
                    router_name: "Router".to_string(),
                    router_prefix: String::new(),
                    http_method: method,
                    path_template: full_path.clone(),
                    handler_name,
                    request_content_type: rust_request_content_type(&parameters),
                    parameters,
                    start_line: start.row + 1,
                    end_line: end.row + 1,
                });
            }
        });
    }

    (routes, handler_inputs)
}

fn extract_rust_attribute_routes(
    source: &str,
    framework: &str,
    handler_parameters: &BTreeMap<String, Vec<IndexedRouteParameter>>,
) -> Vec<IndexedRoute> {
    let mut routes = Vec::new();
    let lines: Vec<&str> = source.lines().collect();
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if !trimmed.starts_with("#[") {
            continue;
        }
        let inner = trimmed
            .trim_start_matches("#[")
            .trim_end_matches(']')
            .trim();
        let Some(open) = inner.find('(') else {
            continue;
        };
        let method = inner[..open].trim().to_ascii_lowercase();
        if !HTTP_METHODS.contains(&method.as_str()) {
            continue;
        }
        let Some(raw_path) = first_quoted_string(&inner[open + 1..]) else {
            continue;
        };
        let (full_path, mut parameters) = rust_attribute_path_and_query(framework, &raw_path);
        let handler_name = rust_following_function_name(&lines, index);
        if let Some(name) = handler_name.as_ref() {
            if let Some(handler) = handler_parameters.get(name) {
                parameters.extend(handler.iter().cloned());
            }
        }
        normalize_parameters(&mut parameters);
        routes.push(IndexedRoute {
            framework: framework.to_string(),
            router_name: "attribute".to_string(),
            router_prefix: String::new(),
            http_method: method.to_ascii_uppercase(),
            path_template: full_path,
            handler_name,
            request_content_type: rust_request_content_type(&parameters),
            parameters,
            start_line: index + 1,
            end_line: index + 1,
        });
    }
    routes
}

fn rust_attribute_path_and_query(
    framework: &str,
    raw_path: &str,
) -> (String, Vec<IndexedRouteParameter>) {
    let mut parameters = Vec::new();
    let path = if framework == "rocket" {
        if let Some((path, query)) = raw_path.split_once('?') {
            for segment in query.split('&') {
                let segment = segment.trim();
                if segment.starts_with('<') && segment.ends_with('>') && segment.len() > 2 {
                    let name = segment[1..segment.len() - 1].trim_end_matches("..").trim();
                    if is_identifier(name) {
                        parameters.push(route_parameter(name, "query"));
                    }
                }
            }
            path
        } else {
            raw_path
        }
    } else {
        raw_path
    };
    let full_path = normalize_path(path);
    parameters.extend(path_parameters(&full_path));
    (full_path, parameters)
}

fn rust_following_function_name(lines: &[&str], attribute_index: usize) -> Option<String> {
    let end = lines.len().min(attribute_index.saturating_add(12));
    for line in &lines[attribute_index + 1..end] {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with("#[") {
            continue;
        }
        let Some(index) = trimmed.find("fn ") else {
            continue;
        };
        let tail = &trimmed[index + 3..];
        let name = tail
            .split(|character: char| character == '(' || character.is_whitespace())
            .next()
            .unwrap_or("")
            .trim();
        if is_identifier(name) {
            return Some(name.to_string());
        }
    }
    None
}

fn rust_handlers<'a>(source: &str, root: Node<'a>) -> BTreeMap<String, Node<'a>> {
    let mut handlers = BTreeMap::new();
    walk(root, &mut |node| {
        if node.kind() != "function_item" {
            return;
        }
        let Some(name) = node
            .child_by_field_name("name")
            .and_then(|value| text(source, value))
            .map(str::trim)
        else {
            return;
        };
        if is_identifier(name) {
            handlers.insert(name.to_string(), node);
        }
    });
    handlers
}

fn rust_struct_models(source: &str, root: Node<'_>) -> BTreeMap<String, Vec<String>> {
    let mut own_fields = BTreeMap::<String, Vec<String>>::new();
    let mut flatten_types = BTreeMap::<String, Vec<String>>::new();
    let mut transparent_types = BTreeMap::<String, String>::new();

    walk(root, &mut |node| {
        if node.kind() != "struct_item" {
            return;
        }
        let Some(name) = node
            .child_by_field_name("name")
            .and_then(|value| text(source, value))
            .map(str::trim)
        else {
            return;
        };
        let Some(raw) = text(source, node) else {
            return;
        };

        let row = node.start_position().row;
        if rust_preceding_serde_has_flag(source, row, "transparent") {
            let Some(target) = rust_transparent_struct_target(raw) else {
                return;
            };
            own_fields.insert(name.to_string(), Vec::new());
            flatten_types.insert(name.to_string(), Vec::new());
            transparent_types.insert(name.to_string(), target);
            return;
        }

        if !raw.contains('{') {
            return;
        }

        let rename_all = rust_preceding_serde_rename_all(source, row);
        own_fields.insert(
            name.to_string(),
            rust_struct_fields(raw, rename_all.as_deref()),
        );
        flatten_types.insert(name.to_string(), rust_struct_flatten_types(raw));
    });

    let names: Vec<String> = own_fields.keys().cloned().collect();
    let mut resolved = BTreeMap::<String, Vec<String>>::new();

    for _ in 0..names.len().max(1) {
        let mut changed = false;
        for name in &names {
            if resolved.contains_key(name) {
                continue;
            }

            if let Some(target) = transparent_types.get(name) {
                let Some(target_fields) = resolved.get(target).cloned() else {
                    continue;
                };
                if !target_fields.is_empty() {
                    resolved.insert(name.clone(), target_fields);
                }
                changed = true;
                continue;
            }

            let local_flatten: Vec<&String> = flatten_types
                .get(name)
                .into_iter()
                .flatten()
                .filter(|target| own_fields.contains_key(*target))
                .collect();
            if !local_flatten
                .iter()
                .all(|target| resolved.contains_key(*target))
            {
                continue;
            }

            let mut fields = own_fields.get(name).cloned().unwrap_or_default();
            for target in local_flatten {
                if let Some(target_fields) = resolved.get(target) {
                    fields.extend(target_fields.iter().cloned());
                }
            }
            fields.sort();
            fields.dedup();
            fields.truncate(256);
            if !fields.is_empty() {
                resolved.insert(name.clone(), fields);
            }
            changed = true;
        }
        if !changed {
            break;
        }
    }

    // Cycles or unresolved external flatten/transparent targets do not erase
    // statically known own fields. Unknown nested contents remain omitted.
    for name in names {
        if resolved.contains_key(&name) {
            continue;
        }
        let mut fields = own_fields.remove(&name).unwrap_or_default();
        fields.sort();
        fields.dedup();
        fields.truncate(256);
        if !fields.is_empty() {
            resolved.insert(name, fields);
        }
    }

    resolved
}

fn rust_transparent_struct_target(raw: &str) -> Option<String> {
    if let (Some(open), Some(close)) = (raw.find('('), raw.rfind(')')) {
        if close > open && !raw[..open].contains('{') {
            let mut inner = raw[open + 1..close].trim().trim_end_matches(',').trim();
            if inner.starts_with("#[") {
                return None;
            }
            if let Some(rest) = inner.strip_prefix("pub ") {
                inner = rest.trim();
            } else if inner.starts_with("pub(") {
                let close_visibility = inner.find(')')?;
                inner = inner[close_visibility + 1..].trim();
            }
            return rust_simple_type_name(inner);
        }
    }

    let open = raw.find('{')?;
    let close = raw.rfind('}')?;
    if close <= open {
        return None;
    }

    let mut declaration: Option<String> = None;
    for raw_line in raw[open + 1..close].lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("#[") {
            return None;
        }
        if declaration.is_some() {
            return None;
        }
        declaration = Some(line.trim_end_matches(',').trim().to_string());
    }

    let mut declaration = declaration?;
    if let Some(rest) = declaration.strip_prefix("pub ") {
        declaration = rest.trim().to_string();
    } else if declaration.starts_with("pub(") {
        let close_visibility = declaration.find(')')?;
        declaration = declaration[close_visibility + 1..].trim().to_string();
    }
    let (_, type_name) = declaration.split_once(':')?;
    rust_simple_type_name(type_name.trim())
}

fn rust_struct_fields(raw: &str, rename_all: Option<&str>) -> Vec<String> {
    let Some(open) = raw.find('{') else {
        return Vec::new();
    };
    let Some(close) = raw.rfind('}') else {
        return Vec::new();
    };
    if close <= open {
        return Vec::new();
    }

    let mut fields = Vec::new();
    let mut pending_rename: Option<String> = None;
    let mut pending_aliases = Vec::<String>::new();
    let mut skip_next = false;
    let mut serde_attribute: Option<String> = None;

    for raw_line in raw[open + 1..close].lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }

        if let Some(attribute) = serde_attribute.as_mut() {
            attribute.push(' ');
            attribute.push_str(line);
            if line.ends_with(']') {
                rust_apply_field_serde_attribute(
                    attribute,
                    &mut pending_rename,
                    &mut pending_aliases,
                    &mut skip_next,
                );
                serde_attribute = None;
            }
            continue;
        }

        if line.starts_with("#[serde(") {
            if line.ends_with(']') {
                rust_apply_field_serde_attribute(
                    line,
                    &mut pending_rename,
                    &mut pending_aliases,
                    &mut skip_next,
                );
            } else {
                serde_attribute = Some(line.to_string());
            }
            continue;
        }
        if line.starts_with("#[") {
            continue;
        }

        let mut declaration = line.trim_end_matches(',').trim();
        if let Some(rest) = declaration.strip_prefix("pub ") {
            declaration = rest.trim();
        } else if declaration.starts_with("pub(") {
            let Some(close_visibility) = declaration.find(')') else {
                pending_rename = None;
                pending_aliases.clear();
                skip_next = false;
                continue;
            };
            declaration = declaration[close_visibility + 1..].trim();
        }
        let Some((field, _)) = declaration.split_once(':') else {
            pending_rename = None;
            pending_aliases.clear();
            skip_next = false;
            continue;
        };
        let field = field.trim();
        if !is_identifier(field) {
            pending_rename = None;
            pending_aliases.clear();
            skip_next = false;
            continue;
        }
        if !skip_next {
            let name = pending_rename
                .take()
                .or_else(|| rename_all.and_then(|rule| rust_apply_serde_rename_all(field, rule)))
                .unwrap_or_else(|| field.to_string());
            if !name.is_empty() && name.len() <= 256 {
                fields.push(name);
            }
            for alias in pending_aliases.drain(..) {
                if !alias.is_empty() && alias.len() <= 256 {
                    fields.push(alias);
                }
            }
        } else {
            pending_rename = None;
            pending_aliases.clear();
        }
        skip_next = false;
    }
    fields.sort();
    fields.dedup();
    fields.truncate(256);
    fields
}

fn rust_struct_flatten_types(raw: &str) -> Vec<String> {
    let Some(open) = raw.find('{') else {
        return Vec::new();
    };
    let Some(close) = raw.rfind('}') else {
        return Vec::new();
    };
    if close <= open {
        return Vec::new();
    }

    let mut flatten_types = Vec::new();
    let mut flatten_next = false;
    let mut serde_attribute: Option<String> = None;

    for raw_line in raw[open + 1..close].lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }

        if let Some(attribute) = serde_attribute.as_mut() {
            attribute.push(' ');
            attribute.push_str(line);
            if line.ends_with(']') {
                flatten_next = rust_serde_has_flag(attribute, "flatten")
                    && !rust_serde_skips_deserialization(attribute);
                serde_attribute = None;
            }
            continue;
        }

        if line.starts_with("#[serde(") {
            if line.ends_with(']') {
                flatten_next =
                    rust_serde_has_flag(line, "flatten") && !rust_serde_skips_deserialization(line);
            } else {
                serde_attribute = Some(line.to_string());
            }
            continue;
        }
        if line.starts_with("#[") {
            continue;
        }

        let mut declaration = line.trim_end_matches(',').trim();
        if let Some(rest) = declaration.strip_prefix("pub ") {
            declaration = rest.trim();
        } else if declaration.starts_with("pub(") {
            let Some(close_visibility) = declaration.find(')') else {
                flatten_next = false;
                continue;
            };
            declaration = declaration[close_visibility + 1..].trim();
        }

        if flatten_next {
            if let Some((_, type_name)) = declaration.split_once(':') {
                if let Some(type_name) = rust_simple_type_name(type_name.trim()) {
                    flatten_types.push(type_name);
                }
            }
        }
        flatten_next = false;
    }

    flatten_types.sort();
    flatten_types.dedup();
    flatten_types
}

fn rust_preceding_serde_has_flag(source: &str, struct_row: usize, flag: &str) -> bool {
    rust_preceding_attributes(source, struct_row)
        .into_iter()
        .any(|attribute| attribute.starts_with("#[serde(") && rust_serde_has_flag(&attribute, flag))
}

fn rust_preceding_serde_rename_all(source: &str, struct_row: usize) -> Option<String> {
    for attribute in rust_preceding_attributes(source, struct_row) {
        if attribute.starts_with("#[serde(") {
            if let Some(value) = rust_serde_rename_all(&attribute) {
                return Some(value);
            }
        }
    }
    None
}

fn rust_preceding_attributes(source: &str, row: usize) -> Vec<String> {
    let lines: Vec<&str> = source.lines().collect();
    if row == 0 || row > lines.len() {
        return Vec::new();
    }

    let mut attributes = Vec::new();
    let mut cursor = row;
    while cursor > 0 {
        cursor -= 1;
        let line = lines[cursor].trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with("#[") && line.ends_with(']') {
            attributes.push(line.to_string());
            continue;
        }

        if line.ends_with(']') {
            let mut parts = vec![line.to_string()];
            let mut found_start = false;
            while cursor > 0 {
                cursor -= 1;
                let previous = lines[cursor].trim();
                if previous.is_empty() {
                    continue;
                }
                parts.push(previous.to_string());
                if previous.starts_with("#[") {
                    found_start = true;
                    break;
                }
            }
            if !found_start {
                break;
            }
            parts.reverse();
            attributes.push(parts.join(" "));
            continue;
        }

        break;
    }
    attributes
}

fn rust_serde_rename_all(attribute: &str) -> Option<String> {
    rust_serde_deserialize_name(attribute, "rename_all")
}

fn rust_serde_deserialize_name(attribute: &str, marker: &str) -> Option<String> {
    let index = rust_find_unquoted_token(attribute, marker)?;
    let tail = attribute[index + marker.len()..].trim_start();

    if let Some(value) = tail.strip_prefix('=') {
        return rust_direct_quoted_value(value);
    }

    let group = tail.strip_prefix('(')?;
    let group = rust_parenthesized_content(group)?;
    let deserialize_index = rust_find_unquoted_token(group, "deserialize")?;
    let deserialize_tail = group[deserialize_index + "deserialize".len()..].trim_start();
    let value = deserialize_tail.strip_prefix('=')?;
    rust_direct_quoted_value(value)
}

fn rust_direct_quoted_value(value: &str) -> Option<String> {
    let value = value.trim_start();
    if !value.starts_with('"') {
        return None;
    }
    first_quoted_string(value)
}

fn rust_find_unquoted_token(value: &str, token: &str) -> Option<usize> {
    let mut in_string = false;
    let mut escaped = false;

    for (index, character) in value.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
                continue;
            }
            match character {
                '\\' => escaped = true,
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }

        if character == '"' {
            in_string = true;
            continue;
        }
        if !value[index..].starts_with(token) {
            continue;
        }

        let previous = value[..index].chars().next_back();
        if previous.is_some_and(rust_serde_identifier_char) {
            continue;
        }
        let next = value[index + token.len()..].chars().next();
        if next.is_some_and(rust_serde_identifier_char) {
            continue;
        }
        return Some(index);
    }

    None
}

fn rust_serde_identifier_char(character: char) -> bool {
    character == '_' || character.is_ascii_alphanumeric()
}

fn rust_parenthesized_content(value: &str) -> Option<&str> {
    let mut depth = 1usize;
    let mut in_string = false;
    let mut escaped = false;

    for (index, character) in value.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
                continue;
            }
            match character {
                '\\' => escaped = true,
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }

        match character {
            '"' => in_string = true,
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&value[..index]);
                }
            }
            _ => {}
        }
    }

    None
}

fn rust_apply_serde_rename_all(field: &str, rule: &str) -> Option<String> {
    let words = rust_field_words(field);
    if words.is_empty() {
        return None;
    }
    let lower_words: Vec<String> = words.iter().map(|word| word.to_ascii_lowercase()).collect();

    let value = match rule {
        "lowercase" => lower_words.join(""),
        "UPPERCASE" => lower_words.join("").to_ascii_uppercase(),
        "PascalCase" => lower_words
            .iter()
            .map(|word| rust_capitalize(word))
            .collect::<String>(),
        "camelCase" => {
            let mut iter = lower_words.iter();
            let first = iter.next()?.clone();
            first + &iter.map(|word| rust_capitalize(word)).collect::<String>()
        }
        "snake_case" => lower_words.join("_"),
        "SCREAMING_SNAKE_CASE" => lower_words.join("_").to_ascii_uppercase(),
        "kebab-case" => lower_words.join("-"),
        "SCREAMING-KEBAB-CASE" => lower_words.join("-").to_ascii_uppercase(),
        _ => return None,
    };
    Some(value)
}

fn rust_field_words(field: &str) -> Vec<String> {
    if field.contains('_') {
        return field
            .split('_')
            .filter(|part| !part.is_empty())
            .map(ToString::to_string)
            .collect();
    }

    let mut words = Vec::new();
    let mut current = String::new();
    let mut previous_lower_or_digit = false;
    for character in field.chars() {
        let boundary = character.is_ascii_uppercase() && previous_lower_or_digit;
        if boundary && !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }
        previous_lower_or_digit = character.is_ascii_lowercase() || character.is_ascii_digit();
        current.push(character);
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

fn rust_capitalize(value: &str) -> String {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return String::new();
    };
    let mut output = String::new();
    output.push(first.to_ascii_uppercase());
    output.extend(chars);
    output
}

fn rust_apply_field_serde_attribute(
    attribute: &str,
    pending_rename: &mut Option<String>,
    pending_aliases: &mut Vec<String>,
    skip_next: &mut bool,
) {
    if rust_serde_skips_deserialization(attribute) || rust_serde_has_flag(attribute, "flatten") {
        *skip_next = true;
    }
    if let Some(rename) = rust_serde_rename(attribute) {
        *pending_rename = Some(rename);
    }
    pending_aliases.extend(rust_serde_aliases(attribute));
}

fn rust_serde_skips_deserialization(attribute: &str) -> bool {
    rust_serde_has_flag(attribute, "skip") || rust_serde_has_flag(attribute, "skip_deserializing")
}

fn rust_serde_has_flag(attribute: &str, flag: &str) -> bool {
    let mut token = String::new();
    let mut in_string = false;
    let mut escaped = false;

    for character in attribute.chars() {
        if in_string {
            if escaped {
                escaped = false;
                continue;
            }
            match character {
                '\\' => escaped = true,
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }

        if character == '"' {
            if token == flag {
                return true;
            }
            token.clear();
            in_string = true;
            continue;
        }

        if character == '_' || character.is_ascii_alphanumeric() {
            token.push(character);
            continue;
        }

        if token == flag {
            return true;
        }
        token.clear();
    }

    token == flag
}

fn rust_serde_aliases(attribute: &str) -> Vec<String> {
    let marker = "alias";
    let mut aliases = Vec::new();
    let mut offset = 0usize;

    while let Some(relative) = attribute[offset..].find(marker) {
        let index = offset + relative;
        if index > 0 {
            let previous = attribute[..index].chars().next_back();
            if previous
                .is_some_and(|character| character == '_' || character.is_ascii_alphanumeric())
            {
                offset = index + marker.len();
                continue;
            }
        }

        let tail = &attribute[index + marker.len()..];
        if tail
            .chars()
            .next()
            .is_some_and(|character| character == '_' || character.is_ascii_alphanumeric())
        {
            offset = index + marker.len();
            continue;
        }

        let trimmed = tail.trim_start();
        let Some(value) = trimmed.strip_prefix('=') else {
            offset = index + marker.len();
            continue;
        };
        let value = value.trim_start();
        if !value.starts_with('"') {
            offset = index + marker.len();
            continue;
        }
        if let Some(alias) = first_quoted_string(value) {
            if !alias.is_empty() && alias.len() <= 256 {
                aliases.push(alias);
            }
        }
        offset = index + marker.len();
    }

    aliases.sort();
    aliases.dedup();
    aliases.truncate(256);
    aliases
}

fn rust_serde_rename(attribute: &str) -> Option<String> {
    rust_serde_deserialize_name(attribute, "rename")
}

fn rust_handler_inputs(
    source: &str,
    handlers: &BTreeMap<String, Node<'_>>,
    models: &BTreeMap<String, Vec<String>>,
) -> Vec<IndexedHandlerInput> {
    let mut output = Vec::new();
    for (name, node) in handlers {
        let Some(function_text) = text(source, *node) else {
            continue;
        };
        let mut parameters = rust_handler_parameters(function_text, models);
        normalize_parameters(&mut parameters);
        if parameters.is_empty() {
            continue;
        }
        let start = node.start_position();
        let end = node.end_position();
        output.push(IndexedHandlerInput {
            handler_name: name.clone(),
            parameters,
            start_line: start.row + 1,
            end_line: end.row + 1,
        });
    }
    output
}

fn rust_handler_parameters(
    function_text: &str,
    models: &BTreeMap<String, Vec<String>>,
) -> Vec<IndexedRouteParameter> {
    let mut output = Vec::new();
    let parameter_text = rust_function_parameter_text(function_text).unwrap_or("");
    for (marker, location) in [
        ("Query<", "query"),
        ("Json<", "json"),
        ("Form<", "form"),
        ("Path<", "path"),
    ] {
        for model in rust_generic_models(parameter_text, marker) {
            if let Some(fields) = models.get(&model) {
                for field in fields {
                    output.push(route_parameter(field, location));
                }
            }
        }
    }

    for binding in rust_header_map_bindings(parameter_text) {
        let marker = format!("{binding}.get(");
        for name in marker_quoted_arguments(function_text, &marker) {
            if !name.is_empty() && name.len() <= 256 {
                output.push(route_parameter(&name, "header"));
            }
        }
    }
    output
}

fn rust_function_parameter_text(function_text: &str) -> Option<&str> {
    let fn_index = function_text.find("fn ")?;
    let open = function_text[fn_index..].find('(')? + fn_index;
    let mut depth = 0usize;
    for (offset, character) in function_text[open..].char_indices() {
        match character {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&function_text[open + 1..open + offset]);
                }
            }
            _ => {}
        }
    }
    None
}

fn rust_generic_models(value: &str, marker: &str) -> Vec<String> {
    let mut output = Vec::new();
    for (index, _) in value.match_indices(marker) {
        if index > 0 {
            let previous = value[..index].chars().next_back();
            if previous
                .is_some_and(|character| character == '_' || character.is_ascii_alphanumeric())
            {
                continue;
            }
        }
        let start = index + marker.len();
        let mut depth = 1usize;
        let mut end = None;
        for (offset, character) in value[start..].char_indices() {
            match character {
                '<' => depth += 1,
                '>' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        end = Some(start + offset);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end) = end else {
            continue;
        };
        let inner = value[start..end].trim();
        if let Some(model) = rust_simple_type_name(inner) {
            output.push(model);
        }
    }
    output.sort();
    output.dedup();
    output
}

fn rust_simple_type_name(value: &str) -> Option<String> {
    rust_simple_type_name_inner(value, 0)
}

fn rust_simple_type_name_inner(value: &str, depth: usize) -> Option<String> {
    if depth > 4 {
        return None;
    }
    let value = value
        .trim()
        .trim_start_matches('&')
        .trim_start_matches("mut ")
        .trim();
    if value.is_empty() {
        return None;
    }

    if let Some((wrapper, inner)) = rust_single_generic_type(value) {
        let wrapper = wrapper.rsplit("::").next().unwrap_or(wrapper).trim();
        if matches!(wrapper, "Option" | "Box") {
            return rust_simple_type_name_inner(inner, depth + 1);
        }
        return None;
    }

    if value
        .chars()
        .any(|character| matches!(character, '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';'))
        || value.chars().any(char::is_whitespace)
    {
        return None;
    }
    let name = value.rsplit("::").next().unwrap_or(value).trim();
    if is_identifier(name) {
        Some(name.to_string())
    } else {
        None
    }
}

fn rust_single_generic_type(value: &str) -> Option<(&str, &str)> {
    let open = value.find('<')?;
    if !value.ends_with('>') {
        return None;
    }
    let wrapper = value[..open].trim();
    if wrapper.is_empty() {
        return None;
    }

    let inner = &value[open + 1..value.len() - 1];
    let mut depth = 0usize;
    for character in inner.chars() {
        match character {
            '<' => depth += 1,
            '>' => {
                if depth == 0 {
                    return None;
                }
                depth -= 1;
            }
            ',' if depth == 0 => return None,
            _ => {}
        }
    }
    if depth != 0 || inner.trim().is_empty() {
        return None;
    }
    Some((wrapper, inner.trim()))
}

fn rust_header_map_bindings(parameter_text: &str) -> Vec<String> {
    let mut output = Vec::new();
    for parameter in parameter_text.split(',') {
        let Some((binding, annotation)) = parameter.split_once(':') else {
            continue;
        };
        if !annotation.contains("HeaderMap") {
            continue;
        }
        let binding = binding.trim().trim_start_matches("mut ").trim();
        if is_identifier(binding) {
            output.push(binding.to_string());
        }
    }
    output
}

fn rust_request_content_type(parameters: &[IndexedRouteParameter]) -> Option<String> {
    if parameters.iter().any(|value| value.location == "json") {
        Some("application/json".to_string())
    } else if parameters.iter().any(|value| value.location == "form") {
        Some("application/x-www-form-urlencoded".to_string())
    } else {
        None
    }
}

fn axum_methods(value: &str) -> Vec<String> {
    let lower = value.to_ascii_lowercase();
    let mut methods = Vec::new();
    for method in HTTP_METHODS {
        if contains_method_call(&lower, method) {
            methods.push(method.to_ascii_uppercase());
        }
    }
    methods.sort();
    methods.dedup();
    methods
}

fn axum_method_handlers(value: &str) -> BTreeMap<String, String> {
    let lower = value.to_ascii_lowercase();
    let mut handlers = BTreeMap::new();
    for method in HTTP_METHODS {
        let needle = format!("{method}(");
        for (index, _) in lower.match_indices(&needle) {
            if index > 0 {
                let previous = lower[..index].chars().next_back();
                if previous
                    .is_some_and(|character| character == '_' || character.is_ascii_alphanumeric())
                {
                    continue;
                }
            }
            let tail = value[index + needle.len()..].trim_start();
            let candidate = tail
                .split(|character: char| {
                    character == ')' || character == ',' || character.is_whitespace()
                })
                .next()
                .unwrap_or("")
                .trim();
            if is_identifier(candidate) {
                handlers
                    .entry(method.to_ascii_uppercase())
                    .or_insert_with(|| candidate.to_string());
                break;
            }
        }
    }
    handlers
}

fn contains_method_call(value: &str, method: &str) -> bool {
    let needle = format!("{method}(");
    value.match_indices(&needle).any(|(index, _)| {
        if index == 0 {
            return true;
        }
        let previous = value[..index].chars().next_back();
        previous.is_some_and(|character| !(character == '_' || character.is_ascii_alphanumeric()))
    })
}
fn keyword_direct_string(value: &str, keyword: &str) -> Option<String> {
    let tail = keyword_value_tail(value, keyword)?;
    let first = tail.chars().next()?;
    if !matches!(first, '"' | '\'') {
        return None;
    }
    let rest = &tail[first.len_utf8()..];
    let end = rest.find(first)?;
    let value = &rest[..end];
    if value.is_empty() || value.len() > 256 {
        return None;
    }
    Some(value.to_string())
}

fn keyword_direct_python_bool(value: &str, keyword: &str) -> Option<bool> {
    let tail = keyword_value_tail(value, keyword)?;
    let token = tail
        .split(|character: char| character == ',' || character == ')' || character.is_whitespace())
        .next()
        .unwrap_or("");
    match token {
        "True" => Some(true),
        "False" => Some(false),
        _ => None,
    }
}

fn static_validation_aliases(
    value: &str,
    local_aliases: &BTreeMap<String, Vec<String>>,
) -> Option<Vec<String>> {
    let tail = keyword_value_tail(value, "validation_alias")?;
    if let Some(alias) = keyword_direct_string(value, "validation_alias") {
        return Some(vec![alias]);
    }
    if tail.trim_start().starts_with("AliasChoices(") {
        return Some(pydantic_static_alias_choices(tail).unwrap_or_default());
    }
    if tail.trim_start().starts_with("AliasPath(") {
        return Some(
            pydantic_static_single_alias_path(tail)
                .into_iter()
                .collect(),
        );
    }
    if let Some(identifier) = keyword_direct_identifier(value, "validation_alias") {
        if let Some(aliases) = local_aliases.get(&identifier) {
            return Some(aliases.clone());
        }
    }
    // An explicit but non-static validation_alias is authoritative. Do not
    // fall back to alias/generator/field-name guesses.
    Some(Vec::new())
}

fn pydantic_field_input_aliases(
    line: &str,
    local_aliases: &BTreeMap<String, Vec<String>>,
) -> Option<Vec<String>> {
    if !line.contains("Field(") {
        return None;
    }

    if let Some(aliases) = static_validation_aliases(line, local_aliases) {
        return Some(aliases);
    }

    if keyword_value_tail(line, "alias").is_some() {
        return Some(keyword_direct_string(line, "alias").into_iter().collect());
    }

    None
}

fn pydantic_static_single_alias_path(value: &str) -> Option<String> {
    let input = value.trim_start().strip_prefix("AliasPath(")?.trim_start();
    let quote = input.chars().next()?;
    if !matches!(quote, '"' | '\'') {
        return None;
    }
    let rest = &input[quote.len_utf8()..];
    let end = rest.find(quote)?;
    let alias = &rest[..end];
    if alias.is_empty() || alias.len() > 256 || alias.contains('\\') {
        return None;
    }

    let mut remaining = rest[end + quote.len_utf8()..].trim_start();
    if let Some(tail) = remaining.strip_prefix(',') {
        remaining = tail.trim_start();
    }
    if !remaining.starts_with(')') {
        return None;
    }
    Some(alias.to_string())
}

fn pydantic_static_alias_choices(value: &str) -> Option<Vec<String>> {
    let mut input = value.trim_start().strip_prefix("AliasChoices(")?;
    let mut aliases = Vec::new();

    loop {
        input = input.trim_start();
        if input.starts_with(')') {
            return (!aliases.is_empty()).then_some(aliases);
        }

        let quote = input.chars().next()?;
        if !matches!(quote, '"' | '\'') {
            return None;
        }
        let rest = &input[quote.len_utf8()..];
        let end = rest.find(quote)?;
        let alias = &rest[..end];
        if alias.is_empty() || alias.len() > 256 || alias.contains('\\') {
            return None;
        }
        aliases.push(alias.to_string());
        if aliases.len() > 32 {
            return None;
        }

        input = rest[end + quote.len_utf8()..].trim_start();
        if let Some(tail) = input.strip_prefix(',') {
            input = tail;
            continue;
        }
        if input.starts_with(')') {
            aliases.sort();
            aliases.dedup();
            return (!aliases.is_empty()).then_some(aliases);
        }
        return None;
    }
}

fn keyword_direct_identifier(value: &str, keyword: &str) -> Option<String> {
    let tail = keyword_value_tail(value, keyword)?;
    let token = tail
        .split(|character: char| character == ',' || character == ')' || character.is_whitespace())
        .next()
        .unwrap_or("")
        .trim();
    if is_identifier(token) {
        Some(token.to_string())
    } else {
        None
    }
}

fn pydantic_local_alias_constants(source: &str, root: Node<'_>) -> BTreeMap<String, Vec<String>> {
    let mut aliases = BTreeMap::new();
    walk(root, &mut |node| {
        if node.kind() != "assignment" || !python_assignment_is_module_level(node) {
            return;
        }
        let Some(left) = node.child_by_field_name("left") else {
            return;
        };
        let Some(right) = node.child_by_field_name("right") else {
            return;
        };
        let Some(name) = text(source, left).map(str::trim) else {
            return;
        };
        let Some(value) = text(source, right).map(str::trim) else {
            return;
        };
        if !is_identifier(name) {
            return;
        }

        let resolved = if value.starts_with("AliasChoices(") {
            pydantic_static_alias_choices(value)
        } else if value.starts_with("AliasPath(") {
            pydantic_static_single_alias_path(value).map(|alias| vec![alias])
        } else {
            None
        };
        if let Some(mut resolved) = resolved {
            resolved.sort();
            resolved.dedup();
            if !resolved.is_empty() {
                aliases.insert(name.to_string(), resolved);
            }
        }
    });
    aliases
}

fn python_assignment_is_module_level(node: Node<'_>) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "function_definition" | "class_definition" | "lambda" => return false,
            "module" => return true,
            _ => current = parent,
        }
    }
    false
}

fn pydantic_alias_generator_bindings(source: &str, root: Node<'_>) -> BTreeMap<String, String> {
    let mut bindings = BTreeMap::new();
    walk(root, &mut |node| {
        if node.kind() != "import_from_statement" {
            return;
        }
        let Some(raw) = text(source, node).map(str::trim) else {
            return;
        };
        let Some(rest) = raw.strip_prefix("from pydantic.alias_generators import ") else {
            return;
        };
        let normalized = rest.replace(['(', ')', '\n', '\r'], " ");
        for item in normalized.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let (imported, local) = item
                .split_once(" as ")
                .map(|(imported, local)| (imported.trim(), local.trim()))
                .unwrap_or((item, item));
            if !matches!(imported, "to_camel" | "to_pascal" | "to_snake") || !is_identifier(local) {
                continue;
            }
            bindings.insert(local.to_string(), imported.to_string());
        }
    });
    bindings
}

fn pydantic_known_alias_generator(
    class_text: &str,
    bindings: &BTreeMap<String, String>,
) -> Option<String> {
    if !class_text.contains("ConfigDict(") {
        return None;
    }
    let local = keyword_direct_identifier(class_text, "alias_generator")?;
    bindings.get(&local).cloned()
}

fn pydantic_apply_alias_generator(field: &str, generator: &str) -> Option<String> {
    if field.starts_with('_') {
        return None;
    }
    let words = rust_field_words(field);
    if words.is_empty() {
        return None;
    }
    let lower: Vec<String> = words.iter().map(|word| word.to_ascii_lowercase()).collect();
    match generator {
        "to_pascal" => Some(lower.iter().map(|word| rust_capitalize(word)).collect()),
        "to_camel" => {
            let mut iter = lower.iter();
            let first = iter.next()?.clone();
            Some(first + &iter.map(|word| rust_capitalize(word)).collect::<String>())
        }
        "to_snake" => Some(lower.join("_")),
        _ => None,
    }
}

fn pydantic_direct_field_declarations(class_text: &str) -> Vec<String> {
    let lines: Vec<&str> = class_text.lines().collect();
    if lines.len() <= 1 {
        return Vec::new();
    }

    let body_indent = lines
        .iter()
        .skip(1)
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            Some(line.len().saturating_sub(line.trim_start().len()))
        })
        .min()
        .unwrap_or(0);
    if body_indent == 0 {
        return Vec::new();
    }

    let mut declarations = Vec::new();
    let mut index = 1usize;
    while index < lines.len() {
        let line = lines[index];
        let trimmed = line.trim();
        let indent = line.len().saturating_sub(line.trim_start().len());
        if trimmed.is_empty() || indent != body_indent {
            index += 1;
            continue;
        }
        if trimmed.starts_with('#')
            || trimmed.starts_with('@')
            || trimmed.starts_with("def ")
            || trimmed.starts_with("async def ")
            || trimmed.starts_with("class ")
            || trimmed.starts_with("model_config")
        {
            index += 1;
            continue;
        }

        let Some((candidate, _)) = trimmed.split_once(':') else {
            index += 1;
            continue;
        };
        let candidate = candidate.trim();
        if !is_identifier(candidate) {
            index += 1;
            continue;
        }

        let mut statement = trimmed.to_string();
        let mut balance = python_grouping_balance(trimmed);
        let mut consumed = 1usize;
        while balance > 0 && index + consumed < lines.len() && consumed < 64 {
            let continuation = lines[index + consumed].trim();
            if !continuation.is_empty() {
                if statement.len() + continuation.len() + 1 > 16 * 1024 {
                    statement.clear();
                    break;
                }
                statement.push(' ');
                statement.push_str(continuation);
                balance += python_grouping_balance(continuation);
            }
            consumed += 1;
        }
        if !statement.is_empty() && balance == 0 {
            declarations.push(statement);
        }
        index += consumed.max(1);
    }
    declarations
}

fn python_grouping_balance(value: &str) -> i32 {
    let mut balance = 0i32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for character in value.chars() {
        if let Some(current_quote) = quote {
            if escaped {
                escaped = false;
                continue;
            }
            if character == '\\' {
                escaped = true;
                continue;
            }
            if character == current_quote {
                quote = None;
            }
            continue;
        }

        match character {
            '\'' | '"' => quote = Some(character),
            '(' | '[' | '{' => balance += 1,
            ')' | ']' | '}' => balance -= 1,
            '#' => break,
            _ => {}
        }
    }
    balance
}

fn pydantic_model_fields(source: &str, root: Node<'_>) -> BTreeMap<String, Vec<String>> {
    let local_aliases = pydantic_local_alias_constants(source, root);
    let alias_generator_bindings = pydantic_alias_generator_bindings(source, root);
    let mut models = BTreeMap::new();
    walk(root, &mut |node| {
        if node.kind() != "class_definition" {
            return;
        }
        let Some(class_text) = text(source, node) else {
            return;
        };
        if !class_text.contains("BaseModel") {
            return;
        }
        let Some(name) = node
            .child_by_field_name("name")
            .and_then(|value| text(source, value))
        else {
            return;
        };
        let alias_generator = pydantic_known_alias_generator(class_text, &alias_generator_bindings);
        let mut fields = Vec::new();
        for declaration in pydantic_direct_field_declarations(class_text) {
            let Some((candidate, _)) = declaration.split_once(':') else {
                continue;
            };
            let candidate = candidate.trim();
            if is_identifier(candidate) && !candidate.starts_with('_') {
                match pydantic_field_input_aliases(&declaration, &local_aliases) {
                    Some(aliases) => fields.extend(aliases),
                    None => fields.push(
                        alias_generator
                            .as_deref()
                            .and_then(|generator| {
                                pydantic_apply_alias_generator(candidate, generator)
                            })
                            .unwrap_or_else(|| candidate.to_string()),
                    ),
                }
            }
        }
        fields.sort();
        fields.dedup();
        if !fields.is_empty() {
            models.insert(name.to_string(), fields);
        }
    });
    models
}

fn fastapi_router_prefixes(
    source: &str,
    root: Node<'_>,
) -> (BTreeMap<String, String>, Vec<IndexedRouteMount>) {
    let mut prefixes = BTreeMap::<String, String>::new();
    let mut mounts = Vec::new();
    walk(root, &mut |node| {
        if node.kind() == "assignment" {
            let Some(left) = node.child_by_field_name("left") else {
                return;
            };
            let Some(right) = node.child_by_field_name("right") else {
                return;
            };
            let Some(name) = text(source, left).map(str::trim) else {
                return;
            };
            let Some(value) = text(source, right) else {
                return;
            };
            if is_identifier(name) && value.contains("APIRouter(") {
                if let Some(prefix) = keyword_string(value, "prefix") {
                    prefixes.insert(name.to_string(), normalize_path(&prefix));
                }
            }
        }

        if node.kind() == "call" {
            let Some(value) = text(source, node) else {
                return;
            };
            if !value.contains(".include_router(") {
                return;
            }
            let Some(open) = value.find(".include_router(") else {
                return;
            };
            let parent_router = value[..open].trim();
            if !is_identifier(parent_router) {
                return;
            }
            let tail = &value[open + ".include_router(".len()..];
            let child = tail
                .split([',', ')'])
                .next()
                .map(str::trim)
                .filter(|candidate| is_identifier(candidate));
            let Some(child) = child else {
                return;
            };
            if let Some(prefix) = keyword_string(value, "prefix") {
                let existing = prefixes.get(child).cloned().unwrap_or_default();
                prefixes.insert(child.to_string(), combine_paths(Some(&prefix), &existing));
                let start = node.start_position();
                let end = node.end_position();
                mounts.push(IndexedRouteMount {
                    framework: "fastapi".to_string(),
                    parent_router: parent_router.to_string(),
                    mounted_binding: child.to_string(),
                    prefix: normalize_path(&prefix),
                    prefix_mode: "prepend".to_string(),
                    start_line: start.row + 1,
                    end_line: end.row + 1,
                });
            } else {
                let start = node.start_position();
                let end = node.end_position();
                mounts.push(IndexedRouteMount {
                    framework: "fastapi".to_string(),
                    parent_router: parent_router.to_string(),
                    mounted_binding: child.to_string(),
                    prefix: "/".to_string(),
                    prefix_mode: "prepend".to_string(),
                    start_line: start.row + 1,
                    end_line: end.row + 1,
                });
            }
        }
    });
    (prefixes, mounts)
}

fn fastapi_function_parameters(
    source: &str,
    function: Node<'_>,
    path: &str,
    model_fields: &BTreeMap<String, Vec<String>>,
    local_aliases: &BTreeMap<String, Vec<String>>,
) -> Vec<IndexedRouteParameter> {
    let Some(parameters_node) = function.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let mut output = Vec::new();
    for parameter in named_children(parameters_node) {
        let Some(raw) = text(source, parameter).map(str::trim) else {
            continue;
        };
        let name = raw
            .trim_start_matches('*')
            .split([':', '='])
            .next()
            .map(str::trim)
            .unwrap_or("");
        if !is_identifier(name) || matches!(name, "self" | "cls") {
            continue;
        }
        if path.contains(&format!("{{{name}}}")) {
            output.push(route_parameter(name, "path"));
            continue;
        }
        let explicit = [
            ("Path(", "path"),
            ("Query(", "query"),
            ("Header(", "header"),
            ("Cookie(", "cookie"),
            ("Form(", "form"),
            ("File(", "form"),
            ("Body(", "json"),
        ]
        .into_iter()
        .find(|(marker, _)| raw.contains(marker));
        if let Some((marker, location)) = explicit {
            if let Some(aliases) = static_validation_aliases(raw, local_aliases) {
                for alias in aliases {
                    output.push(route_parameter(&alias, location));
                }
                continue;
            }

            let alias = keyword_direct_string(raw, "alias");
            let external_name = if let Some(alias) = alias {
                alias
            } else if marker == "Header("
                && keyword_direct_python_bool(raw, "convert_underscores") != Some(false)
            {
                name.replace('_', "-")
            } else {
                name.to_string()
            };
            output.push(route_parameter(&external_name, location));
            continue;
        }

        let annotation = raw
            .split_once(':')
            .map(|(_, tail)| tail.split('=').next().unwrap_or(tail).trim())
            .unwrap_or("");
        let mut expanded_model = false;
        for (model, fields) in model_fields {
            if annotation_contains_type(annotation, model) {
                for field in fields {
                    output.push(route_parameter(field, "json"));
                }
                expanded_model = true;
                break;
            }
        }
        if !expanded_model {
            output.push(route_parameter(name, "query"));
        }
    }
    output
}

fn parse_fastapi_decorator(value: &str) -> Option<(String, String, String)> {
    let trimmed = value.trim().trim_start_matches('@');
    for method in HTTP_METHODS {
        let marker = format!(".{method}(");
        let Some(index) = trimmed.find(&marker) else {
            continue;
        };
        let router = trimmed[..index].trim();
        if !is_identifier(router) {
            continue;
        }
        let args = &trimmed[index + marker.len()..];
        let path = first_quoted_string(args)?;
        return Some((router.to_string(), (*method).to_string(), path));
    }
    None
}

fn member_call(source: &str, node: Node<'_>) -> Option<(String, String)> {
    let function = node.child_by_field_name("function")?;
    if function.kind() != "member_expression" {
        return None;
    }
    let object = function.child_by_field_name("object")?;
    let property = function.child_by_field_name("property")?;
    let object = text(source, object)?.trim();
    let property = text(source, property)?.trim();
    if !is_identifier(object) || !is_identifier(property) {
        return None;
    }
    Some((object.to_string(), property.to_ascii_lowercase()))
}

fn static_string(source: &str, node: Node<'_>) -> Option<String> {
    let raw = text(source, node)?.trim();
    match node.kind() {
        "string" => strip_quotes(raw),
        "template_string" if !raw.contains("${") => raw
            .strip_prefix('\u{0060}')
            .and_then(|value| value.strip_suffix('\u{0060}'))
            .map(ToString::to_string),
        _ => None,
    }
}

fn strip_quotes(value: &str) -> Option<String> {
    let first = value.chars().next()?;
    if !matches!(first, '"' | '\'') || !value.ends_with(first) || value.len() < 2 {
        return None;
    }
    Some(value[1..value.len() - 1].to_string())
}

fn first_quoted_string(value: &str) -> Option<String> {
    for (index, character) in value.char_indices() {
        if matches!(character, '"' | '\'' | '`') {
            let tail = &value[index + character.len_utf8()..];
            let end = tail.find(character)?;
            return Some(tail[..end].to_string());
        }
    }
    None
}

fn keyword_value_tail<'a>(value: &'a str, keyword: &str) -> Option<&'a str> {
    let mut offset = 0usize;
    while let Some(relative) = value[offset..].find(keyword) {
        let index = offset + relative;
        let before_ok = index == 0
            || !value[..index]
                .chars()
                .next_back()
                .is_some_and(|character| character == '_' || character.is_ascii_alphanumeric());
        let after_keyword = &value[index + keyword.len()..];
        let trimmed = after_keyword.trim_start();
        if before_ok {
            if let Some(rest) = trimmed.strip_prefix('=') {
                return Some(rest.trim_start());
            }
        }
        offset = index + keyword.len();
    }
    None
}

fn keyword_string(value: &str, keyword: &str) -> Option<String> {
    first_quoted_string(keyword_value_tail(value, keyword)?)
}

fn keyword_quoted_strings(value: &str, keyword: &str) -> Vec<String> {
    let Some(tail) = keyword_value_tail(value, keyword) else {
        return Vec::new();
    };
    let end = tail
        .find(']')
        .or_else(|| tail.find(')'))
        .unwrap_or(tail.len());
    quoted_strings(&tail[..end])
}

fn quoted_strings(value: &str) -> Vec<String> {
    let mut output = Vec::new();
    let mut chars = value.char_indices().peekable();
    while let Some((index, character)) = chars.next() {
        if !matches!(character, '"' | '\'' | '`') {
            continue;
        }
        let start = index + character.len_utf8();
        let tail = &value[start..];
        let Some(end) = tail.find(character) else {
            break;
        };
        output.push(tail[..end].to_string());
        while let Some((next_index, _)) = chars.peek().copied() {
            if next_index < start + end + character.len_utf8() {
                chars.next();
            } else {
                break;
            }
        }
    }
    output
}

fn path_parameters(path: &str) -> Vec<IndexedRouteParameter> {
    let mut values = Vec::new();
    for segment in path.split('/') {
        if let Some(name) = segment.strip_prefix(':') {
            let name = name.split(['?', '(', '.']).next().unwrap_or(name).trim();
            if is_identifier(name) {
                values.push(route_parameter(name, "path"));
            }
        }
        if segment.starts_with('{') && segment.ends_with('}') && segment.len() > 2 {
            let name = segment[1..segment.len() - 1]
                .split([':', '?'])
                .next()
                .unwrap_or("")
                .trim();
            if is_identifier(name) {
                values.push(route_parameter(name, "path"));
            }
        }
        if segment.starts_with('<') && segment.ends_with('>') && segment.len() > 2 {
            let inner = &segment[1..segment.len() - 1];
            let name = inner
                .rsplit_once(':')
                .map(|(_, name)| name)
                .unwrap_or(inner)
                .trim();
            if is_identifier(name) {
                values.push(route_parameter(name, "path"));
            }
        }
    }
    values
}

fn route_parameter(name: &str, location: &str) -> IndexedRouteParameter {
    IndexedRouteParameter {
        name: name.to_string(),
        location: location.to_string(),
    }
}

fn normalize_parameters(parameters: &mut Vec<IndexedRouteParameter>) {
    parameters
        .sort_by(|left, right| (&left.location, &left.name).cmp(&(&right.location, &right.name)));
    parameters.dedup_by(|left, right| left.location == right.location && left.name == right.name);
    parameters.truncate(256);
}

fn combine_paths(prefix: Option<&str>, path: &str) -> String {
    let prefix = prefix.unwrap_or("").trim();
    let path = path.trim();
    if prefix.is_empty() {
        return normalize_path(path);
    }
    if path.is_empty() {
        return normalize_path(prefix);
    }
    if path == "/" {
        let base = normalize_path(prefix);
        return if base == "/" || base.ends_with('/') {
            base
        } else {
            format!("{base}/")
        };
    }
    normalize_path(&format!(
        "{}/{}",
        prefix.trim_end_matches('/'),
        path.trim_start_matches('/')
    ))
}

fn normalize_path(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return "/".to_string();
    }
    let preserve_trailing_slash = trimmed.len() > 1 && trimmed.ends_with('/');
    let mut path = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    while path.contains("//") {
        path = path.replace("//", "/");
    }
    if path.len() > 1 {
        path = path.trim_end_matches('/').to_string();
        if preserve_trailing_slash {
            path.push('/');
        }
    }
    path
}

fn annotation_contains_type(annotation: &str, type_name: &str) -> bool {
    annotation
        .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .any(|token| token == type_name)
}

fn is_function_like(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "arrow_function" | "function_expression" | "function"
    )
}

fn is_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first == '_' || first.is_ascii_alphabetic())
        && chars.all(|character| character == '_' || character.is_ascii_alphanumeric())
}

fn collect_identifiers(source: &str, node: Node<'_>, callback: &mut impl FnMut(&str)) {
    // Destructuring shorthand (`const { email } = req.body`) uses a dedicated node kind.
    if matches!(
        node.kind(),
        "identifier" | "shorthand_property_identifier_pattern"
    ) {
        if let Some(value) = text(source, node) {
            callback(value.trim());
        }
        return;
    }
    for child in named_children(node) {
        collect_identifiers(source, child, callback);
    }
}

fn named_children(node: Node<'_>) -> Vec<Node<'_>> {
    (0..node.named_child_count())
        .filter_map(|index| node.named_child(index))
        .collect()
}

fn walk<'tree>(node: Node<'tree>, callback: &mut impl FnMut(Node<'tree>)) {
    callback(node);
    for child in named_children(node) {
        walk(child, callback);
    }
}

fn text<'a>(source: &'a str, node: Node<'_>) -> Option<&'a str> {
    node.utf8_text(source.as_bytes()).ok()
}

#[cfg(test)]
mod tests {
    use tree_sitter::Parser;

    use super::{extract_routes, typescript_object_models};

    #[test]
    fn nextjs_function_body_does_not_create_fake_exported_methods() {
        let source = r#"
export function GET() {
  const methods = { POST: true };
  return Response.json(methods);
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _mounts, _handler_inputs) = extract_routes(
            "TypeScript",
            "app/status/route.ts",
            source,
            tree.root_node(),
        );
        assert!(routes
            .iter()
            .any(|route| route.framework == "nextjs" && route.http_method == "GET"));
        assert!(!routes
            .iter()
            .any(|route| route.framework == "nextjs" && route.http_method == "POST"));
    }

    #[test]
    fn extracts_nextjs_reexported_methods_and_catch_all_path() {
        let source = r#"
export { GET, handler as POST } from "./handlers";
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _mounts, _handler_inputs) = extract_routes(
            "TypeScript",
            "app/docs/[...slug]/route.ts",
            source,
            tree.root_node(),
        );
        for method in ["GET", "POST"] {
            let route = routes
                .iter()
                .find(|route| route.framework == "nextjs" && route.http_method == method)
                .expect("re-exported Next.js method");
            assert_eq!(route.path_template, "/docs/{slug}");
            assert!(route
                .parameters
                .iter()
                .any(|parameter| parameter.name == "slug" && parameter.location == "path"));
        }
    }

    #[test]
    fn materializes_nextjs_optional_catch_all_with_safe_single_segment() {
        let source = "export function GET() { return new Response('ok'); }";
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _mounts, _handler_inputs) = extract_routes(
            "TypeScript",
            "src/app/blog/[[...slug]]/route.ts",
            source,
            tree.root_node(),
        );
        let route = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "GET")
            .expect("optional catch-all route");
        assert_eq!(route.path_template, "/blog/{slug}");
    }

    #[test]
    fn extracts_nextjs_app_router_methods_and_dynamic_path() {
        let source = r#"
export async function GET(request: Request) {
  return Response.json({ ok: true });
}

export const POST = async (request: Request) => {
  return Response.json({ created: true });
};
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _mounts, _handler_inputs) = extract_routes(
            "TypeScript",
            "src/app/(dashboard)/users/[id]/route.ts",
            source,
            tree.root_node(),
        );
        let get = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "GET")
            .expect("nextjs GET");
        assert_eq!(get.path_template, "/users/{id}");
        assert!(get
            .parameters
            .iter()
            .any(|parameter| parameter.name == "id" && parameter.location == "path"));
        assert!(routes
            .iter()
            .any(|route| route.framework == "nextjs" && route.http_method == "POST"));
    }

    #[test]
    fn maps_nextjs_server_context_inputs_without_request_parameter() {
        let source = r#"
import { cookies, headers } from "next/headers";

export async function GET() {
  const cookieStore = await cookies();
  const headerStore = await headers();
  const session = cookieStore.get("session");
  const csrf = (await cookies()).get("csrf-token");
  const tenant = headerStore.get("X-Tenant");
  const trace = (await headers()).get("X-Trace");
  const dynamic = "secret";
  cookieStore.get(dynamic);
  return Response.json({ session, csrf, tenant, trace });
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, handler_inputs) = extract_routes(
            "TypeScript",
            "src/app/session/route.ts",
            source,
            tree.root_node(),
        );
        let route = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "GET")
            .expect("GET route");
        for field in ["session", "csrf-token"] {
            assert!(route
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "cookie" }));
        }
        for field in ["X-Tenant", "X-Trace"] {
            assert!(route
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "header" }));
        }
        assert!(!route
            .parameters
            .iter()
            .any(|parameter| parameter.name == "secret"));
        assert!(handler_inputs.iter().any(|input| {
            input.handler_name == "GET"
                && input
                    .parameters
                    .iter()
                    .any(|parameter| parameter.name == "session" && parameter.location == "cookie")
                && input
                    .parameters
                    .iter()
                    .any(|parameter| parameter.name == "X-Tenant" && parameter.location == "header")
        }));
    }
    #[test]
    fn maps_direct_nextjs_json_type_assertions_conservatively() {
        let source = r#"
interface BaseUser {
  email: string;
  profile: {
    displayName: string;
  };
}

type CreateUser = BaseUser & {
  role: string;
};

type AliasCreate = CreateUser;

export async function POST(request: Request) {
  const payload = await request.json() as CreateUser;
  return Response.json(payload);
}

export async function PUT(request: Request) {
  const payload = (await request.json()) as AliasCreate;
  return Response.json(payload);
}

export async function PATCH(request: Request) {
  const payload = validate(await request.json()) as CreateUser;
  return Response.json(payload);
}

export async function DELETE(request: Request) {
  const payload = await request.json() as ImportedPayload;
  return Response.json(payload);
}

export async function OPTIONS(request: Request) {
  const payload = await request.json() as CreateUser | BaseUser;
  return Response.json(payload);
}

export async function HEAD(request: Request) {
  const payload = request.json() as CreateUser;
  return Response.json(payload);
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes(
            "TypeScript",
            "src/app/users/route.ts",
            source,
            tree.root_node(),
        );

        for method in ["POST", "PUT"] {
            let route = routes
                .iter()
                .find(|route| route.framework == "nextjs" && route.http_method == method)
                .expect("typed assertion route");
            for field in ["email", "profile", "role"] {
                assert!(route
                    .parameters
                    .iter()
                    .any(|parameter| { parameter.name == field && parameter.location == "json" }));
            }
            assert!(!route
                .parameters
                .iter()
                .any(|parameter| parameter.name == "displayName"));
        }

        for method in ["PATCH", "DELETE", "OPTIONS", "HEAD"] {
            let route = routes
                .iter()
                .find(|route| route.framework == "nextjs" && route.http_method == method)
                .expect("conservative route");
            assert!(!route.parameters.iter().any(|parameter| {
                parameter.location == "json"
                    && matches!(
                        parameter.name.as_str(),
                        "email" | "profile" | "role" | "displayName"
                    )
            }));
        }
    }

    #[test]
    fn resolves_local_typescript_type_alias_chains_conservatively() {
        let source = r#"
interface BaseUser {
  email: string;
  profile: {
    displayName: string;
  };
}

type UserPayload = BaseUser;
type CreateUser = UserPayload;
type DeepCreateUser = CreateUser;

type UnknownAlias = ImportedPayload;
type CycleA = CycleB;
type CycleB = CycleA;
type GenericAlias = Record<string, string>;
type UnionAlias = BaseUser | { phone: string };

export async function POST(request: Request) {
  const payload: DeepCreateUser = await request.json();
  return Response.json(payload);
}

export async function PUT(request: Request) {
  const payload: UnknownAlias = await request.json();
  return Response.json(payload);
}

export async function PATCH(request: Request) {
  const payload: CycleA = await request.json();
  return Response.json(payload);
}

export async function DELETE(request: Request) {
  const payload: GenericAlias = await request.json();
  return Response.json(payload);
}

export async function OPTIONS(request: Request) {
  const payload: UnionAlias = await request.json();
  return Response.json(payload);
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes(
            "TypeScript",
            "src/app/users/route.ts",
            source,
            tree.root_node(),
        );

        let post = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "POST")
            .expect("POST route");
        for field in ["email", "profile"] {
            assert!(post
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }
        assert!(!post
            .parameters
            .iter()
            .any(|parameter| parameter.name == "displayName"));

        for method in ["PUT", "PATCH", "DELETE", "OPTIONS"] {
            let route = routes
                .iter()
                .find(|route| route.framework == "nextjs" && route.http_method == method)
                .expect("conservative route");
            assert!(!route.parameters.iter().any(|parameter| {
                parameter.location == "json"
                    && matches!(parameter.name.as_str(), "email" | "profile" | "displayName")
            }));
        }
    }

    #[test]
    fn resolves_bounded_local_typescript_utility_request_models() {
        let source = r#"
interface BaseUser {
  email: string;
  profile: {
    displayName: string;
  };
  role: string;
  enabled: boolean;
}

type DraftUser = Partial<BaseUser>;
type RequiredDraft = Required<DraftUser>;
type PublicUser = Pick<BaseUser, "email" | "profile">;
type NoRoleUser = Omit<BaseUser, "role" | "enabled">;
type ReadonlyUser = Readonly<BaseUser>;

type DynamicPick = Pick<BaseUser, keyof BaseUser>;
type NestedUtility = Partial<Pick<BaseUser, "email">>;
type ImportedPick = Pick<ImportedPayload, "email">;

export async function POST(request: Request) {
  const payload: DraftUser = await request.json();
  return Response.json(payload);
}

export async function PUT(request: Request) {
  const payload: RequiredDraft = await request.json();
  return Response.json(payload);
}

export async function PATCH(request: Request) {
  const payload: PublicUser = await request.json();
  return Response.json(payload);
}

export async function DELETE(request: Request) {
  const payload: NoRoleUser = await request.json();
  return Response.json(payload);
}

export async function OPTIONS(request: Request) {
  const payload: ReadonlyUser = await request.json();
  return Response.json(payload);
}

export async function HEAD(request: Request) {
  const payload: DynamicPick = await request.json();
  return Response.json(payload);
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes(
            "TypeScript",
            "src/app/users/route.ts",
            source,
            tree.root_node(),
        );

        for method in ["POST", "PUT", "OPTIONS"] {
            let route = routes
                .iter()
                .find(|route| route.framework == "nextjs" && route.http_method == method)
                .expect("identity utility route");
            for field in ["email", "profile", "role", "enabled"] {
                assert!(route
                    .parameters
                    .iter()
                    .any(|parameter| { parameter.name == field && parameter.location == "json" }));
            }
            assert!(!route
                .parameters
                .iter()
                .any(|parameter| parameter.name == "displayName"));
        }

        let patch = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "PATCH")
            .expect("Pick route");
        for field in ["email", "profile"] {
            assert!(patch
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }
        for field in ["role", "enabled", "displayName"] {
            assert!(!patch
                .parameters
                .iter()
                .any(|parameter| parameter.name == field));
        }

        let delete = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "DELETE")
            .expect("Omit route");
        for field in ["email", "profile"] {
            assert!(delete
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }
        for field in ["role", "enabled", "displayName"] {
            assert!(!delete
                .parameters
                .iter()
                .any(|parameter| parameter.name == field));
        }

        let head = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "HEAD")
            .expect("dynamic utility route");
        assert!(!head.parameters.iter().any(|parameter| {
            matches!(
                parameter.name.as_str(),
                "email" | "profile" | "role" | "enabled" | "displayName"
            ) && parameter.location == "json"
        }));

        let models = typescript_object_models(source, tree.root_node());
        assert!(!models.contains_key("DynamicPick"));
        assert!(!models.contains_key("NestedUtility"));
        assert!(!models.contains_key("ImportedPick"));
    }

    #[test]
    fn resolves_local_typescript_intersection_models_conservatively() {
        let source = r#"
interface BaseUser {
  email: string;
  profile: {
    displayName: string;
  };
}

interface Audited {
  auditId: string;
}

type CreateUser = BaseUser & Audited & {
  role: string;
};

type InlinePair = {
  first: string;
} & {
  second: string;
};

type UnknownParent = BaseUser & ImportedShape & {
  localOnly: string;
};

type GenericIntersection = BaseUser & Record<string, string>;
type UnionModel = BaseUser | Audited;

export async function POST(request: Request) {
  const payload: CreateUser = await request.json();
  return Response.json(payload);
}

export async function PUT(request: Request) {
  const payload: InlinePair = await request.json();
  return Response.json(payload);
}

export async function PATCH(request: Request) {
  const payload: UnknownParent = await request.json();
  return Response.json(payload);
}

export async function DELETE(request: Request) {
  const payload: GenericIntersection = await request.json();
  return Response.json(payload);
}

export async function OPTIONS(request: Request) {
  const payload: UnionModel = await request.json();
  return Response.json(payload);
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes(
            "TypeScript",
            "src/app/admin/route.ts",
            source,
            tree.root_node(),
        );

        let post = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "POST")
            .expect("POST route");
        for field in ["email", "profile", "auditId", "role"] {
            assert!(post
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }
        assert!(!post
            .parameters
            .iter()
            .any(|parameter| parameter.name == "displayName"));

        let put = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "PUT")
            .expect("PUT route");
        for field in ["first", "second"] {
            assert!(put
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }

        for method in ["PATCH", "DELETE", "OPTIONS"] {
            let route = routes
                .iter()
                .find(|route| route.framework == "nextjs" && route.http_method == method)
                .expect("conservative route");
            assert!(!route.parameters.iter().any(|parameter| {
                parameter.location == "json"
                    && matches!(
                        parameter.name.as_str(),
                        "email" | "profile" | "auditId" | "localOnly" | "first" | "second"
                    )
            }));
        }
    }

    #[test]
    fn resolves_local_typescript_interface_inheritance_without_promoting_nested_fields() {
        let source = r#"
interface BaseUser {
  email: string;
  profile: {
    displayName: string;
    timezone: string;
  };
}

interface Audited {
  auditId: string;
}

interface AdminUser extends BaseUser, Audited {
  role: string;
}

interface UnknownParentUser extends ImportedUser {
  localOnly: string;
}

interface CycleA extends CycleB {
  a: string;
}

interface CycleB extends CycleA {
  b: string;
}

export async function POST(request: Request) {
  const payload: AdminUser = await request.json();
  return Response.json(payload);
}

export async function PUT(request: Request) {
  const payload: UnknownParentUser = await request.json();
  return Response.json(payload);
}

export async function PATCH(request: Request) {
  const payload: CycleA = await request.json();
  return Response.json(payload);
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes(
            "TypeScript",
            "src/app/admin/route.ts",
            source,
            tree.root_node(),
        );

        let post = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "POST")
            .expect("POST route");
        for field in ["email", "profile", "auditId", "role"] {
            assert!(post
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }
        for nested in ["displayName", "timezone"] {
            assert!(!post
                .parameters
                .iter()
                .any(|parameter| parameter.name == nested));
        }

        let put = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "PUT")
            .expect("PUT route");
        assert!(!put.parameters.iter().any(|parameter| {
            matches!(parameter.name.as_str(), "localOnly" | "email") && parameter.location == "json"
        }));

        let patch = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "PATCH")
            .expect("PATCH route");
        assert!(!patch.parameters.iter().any(|parameter| {
            matches!(parameter.name.as_str(), "a" | "b") && parameter.location == "json"
        }));
    }

    #[test]
    fn maps_explicit_typescript_json_body_models_without_guessing_complex_types() {
        let source = r#"
interface CreateUser {
  email: string;
  displayName?: string;
  "x-client-id": string;
}

type UpdateUser = {
  timezone: string;
  locale?: string;
};

type Ambiguous = { email: string } | { phone: string };

interface ExtendedUser extends CreateUser {
  admin: boolean;
}

export async function POST(request: Request) {
  const payload: CreateUser = await request.json();
  return Response.json(payload);
}

export async function PUT(request: Request) {
  const payload: UpdateUser = await request.json();
  return Response.json(payload);
}

export async function PATCH(request: Request) {
  const payload: Ambiguous = await request.json();
  return Response.json(payload);
}

export async function DELETE(request: Request) {
  const payload: ExtendedUser = await request.json();
  return Response.json(payload);
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, handler_inputs) = extract_routes(
            "TypeScript",
            "src/app/users/route.ts",
            source,
            tree.root_node(),
        );

        let post = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "POST")
            .expect("POST route");
        for field in ["email", "displayName", "x-client-id"] {
            assert!(post
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }
        assert_eq!(
            post.request_content_type.as_deref(),
            Some("application/json")
        );

        let put = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "PUT")
            .expect("PUT route");
        for field in ["timezone", "locale"] {
            assert!(put
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }

        let patch = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "PATCH")
            .expect("PATCH route");
        assert!(!patch.parameters.iter().any(|parameter| {
            matches!(parameter.name.as_str(), "email" | "phone") && parameter.location == "json"
        }));

        let delete = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "DELETE")
            .expect("DELETE route");
        // Same-file interface inheritance is resolved (see
        // resolves_local_typescript_interface_inheritance_without_promoting_nested_fields).
        for field in ["email", "displayName", "x-client-id", "admin"] {
            assert!(delete
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }

        assert!(handler_inputs.iter().any(|input| {
            input.handler_name == "POST"
                && input.parameters.iter().any(|parameter| {
                    parameter.name == "x-client-id" && parameter.location == "json"
                })
        }));
    }

    #[test]
    fn maps_nextjs_request_inputs_to_source_routes() {
        let source = r#"
import { NextRequest } from "next/server";

export async function GET(request: NextRequest) {
  const q = request.nextUrl.searchParams.get("q");
  const params = request.nextUrl.searchParams;
  const page = params.get("page");
  const tenant = request.headers.get("X-Tenant");
  const session = request.cookies.get("session");
  const cookies = request.cookies;
  const csrf = cookies.get("csrf-token");
  const dynamic = "secret";
  request.nextUrl.searchParams.get(dynamic);
  request.cookies.get(dynamic);
  return Response.json({ q, page, tenant, session, csrf });
}

export async function POST(request: Request) {
  const { email, password: secret } = await request.json();
  return Response.json({ email, secret });
}

export async function PUT(request: Request) {
  const payload = await request.json();
  return Response.json({
    name: payload.displayName,
    timezone: payload["timezone"],
  });
}

export const PATCH = async (request: Request) => {
  const form = await request.formData();
  const avatar = form.get("avatar");
  return Response.json({ avatar });
};
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _mounts, handler_inputs) = extract_routes(
            "TypeScript",
            "src/app/users/[id]/route.ts",
            source,
            tree.root_node(),
        );

        let get = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "GET")
            .expect("GET route");
        assert_eq!(get.handler_name.as_deref(), Some("GET"));
        for field in ["q", "page"] {
            assert!(get
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "query" }));
        }
        assert!(get
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "X-Tenant" && parameter.location == "header" }));
        for field in ["session", "csrf-token"] {
            assert!(get
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "cookie" }));
        }
        assert!(!get
            .parameters
            .iter()
            .any(|parameter| parameter.name == "secret"));
        assert!(get
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "id" && parameter.location == "path" }));

        let post = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "POST")
            .expect("POST route");
        for field in ["email", "password"] {
            assert!(post
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }
        assert_eq!(
            post.request_content_type.as_deref(),
            Some("application/json")
        );

        let put = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "PUT")
            .expect("PUT route");
        for field in ["displayName", "timezone"] {
            assert!(put
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }

        let patch = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "PATCH")
            .expect("PATCH route");
        assert!(patch
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "avatar" && parameter.location == "form" }));
        assert_eq!(
            patch.request_content_type.as_deref(),
            Some("application/x-www-form-urlencoded")
        );

        assert!(handler_inputs.iter().any(|input| {
            input.handler_name == "GET"
                && input
                    .parameters
                    .iter()
                    .any(|parameter| parameter.name == "X-Tenant" && parameter.location == "header")
                && input
                    .parameters
                    .iter()
                    .any(|parameter| parameter.name == "session" && parameter.location == "cookie")
                && input.parameters.iter().any(|parameter| {
                    parameter.name == "csrf-token" && parameter.location == "cookie"
                })
        }));
    }

    #[test]
    fn preserves_local_handler_identity_for_nextjs_named_reexport() {
        let source = r#"
async function create(request: Request) {
  const { email } = await request.json();
  return Response.json({ email });
}

export { create as POST };
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _mounts, handler_inputs) =
            extract_routes("TypeScript", "app/users/route.ts", source, tree.root_node());
        let route = routes
            .iter()
            .find(|route| route.framework == "nextjs" && route.http_method == "POST")
            .expect("named re-export route");
        assert_eq!(route.handler_name.as_deref(), Some("create"));
        assert!(route
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "email" && parameter.location == "json" }));
        assert!(handler_inputs.iter().any(|input| {
            input.handler_name == "create"
                && input
                    .parameters
                    .iter()
                    .any(|parameter| parameter.name == "email" && parameter.location == "json")
        }));
    }
    #[test]
    fn extracts_express_route_inputs_and_mount_prefix() {
        let source = r#"
const express = require("express");
const app = express();
const auth = express.Router();
app.use("/api", auth);
const login = (req, res) => {
  const { email, password } = req.body;
  const next = req.query.next;
  return res.json({ ok: true, next });
};
auth.post("/login/:tenant", login);
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _mounts, handler_inputs) =
            extract_routes("JavaScript", "src/server.js", source, tree.root_node());
        let route = routes
            .iter()
            .find(|value| value.path_template == "/api/login/:tenant")
            .expect("route");
        assert_eq!(route.http_method, "POST");
        assert!(route
            .parameters
            .iter()
            .any(|value| value.name == "tenant" && value.location == "path"));
        assert!(route
            .parameters
            .iter()
            .any(|value| value.name == "email" && value.location == "json"));
        assert!(route
            .parameters
            .iter()
            .any(|value| value.name == "password" && value.location == "json"));
        assert!(route
            .parameters
            .iter()
            .any(|value| value.name == "next" && value.location == "query"));
        let handler = handler_inputs
            .iter()
            .find(|value| value.handler_name == "login")
            .expect("handler");
        assert!(handler
            .parameters
            .iter()
            .any(|value| value.name == "email" && value.location == "json"));
        assert!(handler
            .parameters
            .iter()
            .any(|value| value.name == "next" && value.location == "query"));
    }

    #[test]
    fn extracts_cross_file_mount_candidates() {
        let source = r#"
import authRouter from "./routes/auth";
app.use("/api/auth", authRouter);
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (_routes, mounts, _handler_inputs) =
            extract_routes("JavaScript", "src/server.js", source, tree.root_node());
        let mount = mounts
            .iter()
            .find(|value| value.mounted_binding == "authRouter")
            .expect("mount");
        assert_eq!(mount.prefix, "/api/auth");
        assert_eq!(mount.framework, "express");
    }

    #[test]
    fn maps_flask_request_fields_to_source_routes() {
        let source = r#"
from flask import Flask, request

app = Flask(__name__)

@app.get("/users/<int:user_id>")
def show_user(user_id):
    q = request.args.get("q")
    args = request.args
    page = args.get("page")
    tenant = request.headers.get("X-Tenant")
    headers = request.headers
    trace = headers["X-Trace"]
    session = request.cookies.get("session")
    dynamic = "secret"
    request.args.get(dynamic)
    return {"id": user_id, "q": q, "page": page, "tenant": tenant, "trace": trace, "session": session}

@app.post("/users")
def create_user():
    payload = request.get_json(silent=True)
    email = payload.get("email")
    timezone = payload["timezone"]
    display_name = request.json.get("displayName")
    return {"email": email, "timezone": timezone, "displayName": display_name}

@app.patch("/users/<int:user_id>")
def update_user(user_id):
    form = request.form
    email = form.get("email")
    csrf = request.form["csrf"]
    return {"id": user_id, "email": email, "csrf": csrf}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _mounts, handler_inputs) =
            extract_routes("Python", "app.py", source, tree.root_node());

        let get = routes
            .iter()
            .find(|route| route.framework == "flask" && route.http_method == "GET")
            .expect("Flask GET route");
        for (name, location) in [
            ("user_id", "path"),
            ("q", "query"),
            ("page", "query"),
            ("X-Tenant", "header"),
            ("X-Trace", "header"),
            ("session", "cookie"),
        ] {
            assert!(get
                .parameters
                .iter()
                .any(|parameter| { parameter.name == name && parameter.location == location }));
        }
        assert!(!get
            .parameters
            .iter()
            .any(|parameter| parameter.name == "secret"));

        let post = routes
            .iter()
            .find(|route| route.framework == "flask" && route.http_method == "POST")
            .expect("Flask POST route");
        for field in ["email", "timezone", "displayName"] {
            assert!(post
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }
        assert_eq!(
            post.request_content_type.as_deref(),
            Some("application/json")
        );

        let patch = routes
            .iter()
            .find(|route| route.framework == "flask" && route.http_method == "PATCH")
            .expect("Flask PATCH route");
        for field in ["email", "csrf"] {
            assert!(patch
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "form" }));
        }
        assert_eq!(
            patch.request_content_type.as_deref(),
            Some("application/x-www-form-urlencoded")
        );

        assert!(handler_inputs.iter().any(|input| {
            input.handler_name == "create_user"
                && input
                    .parameters
                    .iter()
                    .any(|parameter| parameter.name == "email" && parameter.location == "json")
        }));
    }
    #[test]
    fn extracts_only_method_evidenced_django_routes() {
        let source = r#"
import json
from django.urls import path
from django.views.decorators.http import require_GET, require_POST, require_safe, require_http_methods

@require_GET
def user(request, id):
    q = request.GET.get("q")
    headers = request.headers
    tenant = headers["X-Tenant"]
    session = request.COOKIES.get("session")
    form = request.POST
    ignored = form.get("should_not_probe")
    return (q, tenant, session, ignored)

@require_safe
def health(request):
    return None

@require_http_methods(["POST", "PATCH"])
def update(request, id):
    form = request.POST
    email = form.get("email")
    admin = request.headers.get("X-Admin")
    return (email, admin)

@require_POST
def create_json(request):
    payload = json.loads(request.body)
    email = payload.get("email")
    timezone = payload["timezone"]
    dynamic = "secret"
    payload.get(dynamic)
    return (email, timezone)

@require_POST
def ambiguous_body(request):
    payload = json.loads(request.body)
    email = payload.get("jsonEmail")
    form_email = request.POST.get("formEmail")
    return (email, form_email)

def undecorated(request):
    return None

urlpatterns = [
    path("users/<int:id>/", user),
    path("health/", health),
    path("users/<int:id>/update/", update),
    path("json/", create_json),
    path("ambiguous/", ambiguous_body),
    path("plain/", undecorated),
    path("external/", views.external),
]
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, handler_inputs) =
            extract_routes("Python", "urls.py", source, tree.root_node());

        let user = routes
            .iter()
            .find(|route| {
                route.framework == "django"
                    && route.http_method == "GET"
                    && route.path_template == "/users/<int:id>/"
            })
            .expect("django GET route");
        assert_eq!(user.handler_name.as_deref(), Some("user"));
        assert!(user
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "id" && parameter.location == "path" }));
        assert!(user
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "q" && parameter.location == "query" }));
        assert!(user
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "X-Tenant" && parameter.location == "header" }));
        assert!(user
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "session" && parameter.location == "cookie" }));
        assert!(!user.parameters.iter().any(|parameter| {
            parameter.name == "should_not_probe" && parameter.location == "form"
        }));

        assert!(routes.iter().any(|route| {
            route.framework == "django"
                && route.http_method == "GET"
                && route.path_template == "/health/"
        }));
        assert!(routes.iter().any(|route| {
            route.framework == "django"
                && route.http_method == "HEAD"
                && route.path_template == "/health/"
        }));
        for method in ["POST", "PATCH"] {
            let route = routes
                .iter()
                .find(|route| {
                    route.framework == "django"
                        && route.http_method == method
                        && route.path_template == "/users/<int:id>/update/"
                })
                .expect("django write route");
            assert!(route
                .parameters
                .iter()
                .any(|parameter| { parameter.name == "email" && parameter.location == "form" }));
            assert!(route.parameters.iter().any(|parameter| {
                parameter.name == "X-Admin" && parameter.location == "header"
            }));
            assert_eq!(
                route.request_content_type.as_deref(),
                Some("application/x-www-form-urlencoded")
            );
        }
        let json_route = routes
            .iter()
            .find(|route| {
                route.framework == "django"
                    && route.http_method == "POST"
                    && route.path_template == "/json/"
            })
            .expect("django JSON route");
        for field in ["email", "timezone"] {
            assert!(json_route
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }
        assert!(!json_route
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "secret" && parameter.location == "json" }));
        assert_eq!(
            json_route.request_content_type.as_deref(),
            Some("application/json")
        );

        let ambiguous = routes
            .iter()
            .find(|route| {
                route.framework == "django"
                    && route.http_method == "POST"
                    && route.path_template == "/ambiguous/"
            })
            .expect("django ambiguous body route");
        assert!(!ambiguous
            .parameters
            .iter()
            .any(|parameter| { matches!(parameter.location.as_str(), "json" | "form") }));
        assert!(ambiguous.request_content_type.is_none());

        assert!(!routes.iter().any(|route| route.path_template == "/plain/"));
        assert!(!routes
            .iter()
            .any(|route| route.path_template == "/external/"));
        assert!(handler_inputs.iter().any(|input| {
            input.handler_name == "user"
                && input.parameters.iter().any(|parameter| {
                    parameter.name == "should_not_probe" && parameter.location == "form"
                })
        }));
        assert!(handler_inputs.iter().any(|input| {
            input.handler_name == "ambiguous_body"
                && input
                    .parameters
                    .iter()
                    .any(|parameter| parameter.name == "jsonEmail" && parameter.location == "json")
                && input
                    .parameters
                    .iter()
                    .any(|parameter| parameter.name == "formEmail" && parameter.location == "form")
        }));
    }
    #[test]
    fn extracts_flask_routes_blueprints_and_converters() {
        let source = r#"
from flask import Flask, Blueprint

app = Flask(__name__)
api = Blueprint("api", __name__, url_prefix = "/v1")

@app.route("/health", methods = ["GET", "HEAD"])
def health():
    return "ok"

@api.post("/users/<int:user_id>")
def create_user(user_id):
    return {"id": user_id}

app.register_blueprint(api, url_prefix = "/api")
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, mounts, _handler_inputs) =
            extract_routes("Python", "app.py", source, tree.root_node());
        assert!(routes.iter().any(|route| {
            route.framework == "flask"
                && route.http_method == "GET"
                && route.path_template == "/health"
        }));
        assert!(routes.iter().any(|route| {
            route.framework == "flask"
                && route.http_method == "HEAD"
                && route.path_template == "/health"
        }));
        let user = routes
            .iter()
            .find(|route| {
                route.framework == "flask"
                    && route.http_method == "POST"
                    && route.path_template == "/api/users/<int:user_id>"
            })
            .expect("flask typed route");
        assert!(user
            .parameters
            .iter()
            .any(|parameter| parameter.name == "user_id" && parameter.location == "path"));
        assert!(mounts.iter().any(|mount| {
            mount.framework == "flask"
                && mount.parent_router == "app"
                && mount.mounted_binding == "api"
                && mount.prefix == "/api"
        }));
    }

    #[test]
    fn extracts_laravel_form_request_rule_keys_as_ambiguous_body_inputs() {
        let source = r#"<?php
namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

class StoreUserRequest extends FormRequest
{
    public function rules(): array
    {
        return [
            'email' => ['required', 'email'],
            "password" => 'required|min:12',
            'profile.name' => ['nullable', 'string'],
            'items.*.sku' => ['required', 'string'],
            'metadata' => [
                'nested' => 'not-a-top-level-validation-key',
            ],
        ];
    }
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (_routes, _mounts, inputs) = extract_routes(
            "PHP",
            "app/Http/Requests/StoreUserRequest.php",
            source,
            tree.root_node(),
        );
        let request = inputs
            .iter()
            .find(|input| input.handler_name == "StoreUserRequest")
            .expect("FormRequest evidence");
        for field in [
            "email",
            "password",
            "profile.name",
            "items.*.sku",
            "metadata",
        ] {
            assert!(request
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "body" }));
        }
        assert!(!request
            .parameters
            .iter()
            .any(|parameter| parameter.name == "nested"));
    }

    #[test]
    fn extracts_static_laravel_inline_validation_fields_with_safe_location_promotion() {
        let source = r#"<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;

class UserController
{
    public function ambiguous(Request $request)
    {
        $validated = $request->validate([
            'email' => ['required', 'email'],
            'profile.name' => ['nullable', 'string'],
        ]);
    }

    public function json(Request $request)
    {
        $email = $request->json('email');
        $validated = $request->validate([
            'email' => ['required', 'email'],
            'password' => ['required'],
        ]);
    }

    public function form(Request $request)
    {
        $csrf = $request->post('csrf');
        $validated = request()->validate([
            'email' => ['required', 'email'],
        ]);
    }

    public function dynamic(Request $request)
    {
        $rules = ['secret' => 'required'];
        $validated = $request->validate($rules);
    }
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (_routes, _mounts, inputs) = extract_routes(
            "PHP",
            "app/Http/Controllers/UserController.php",
            source,
            tree.root_node(),
        );

        let ambiguous = inputs
            .iter()
            .find(|input| input.handler_name == "ambiguous")
            .expect("ambiguous handler");
        for field in ["email", "profile.name"] {
            assert!(ambiguous
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "body" }));
        }

        let json = inputs
            .iter()
            .find(|input| input.handler_name == "json")
            .expect("json handler");
        assert!(json
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "password" && parameter.location == "json" }));

        let form = inputs
            .iter()
            .find(|input| input.handler_name == "form")
            .expect("form handler");
        assert!(form
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "email" && parameter.location == "form" }));

        let dynamic = inputs.iter().find(|input| input.handler_name == "dynamic");
        assert!(
            dynamic.is_none()
                || !dynamic
                    .unwrap()
                    .parameters
                    .iter()
                    .any(|parameter| { parameter.name == "secret" })
        );
    }
    #[test]
    fn extracts_laravel_controller_request_inputs() {
        let source = r#"<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;

class UserController
{
    public function store(Request $request)
    {
        $email = $request->json('email');
        $timezone = $request->json()->get('timezone');
        $source = $request->query('source');
        $tenant = $request->header('X-Tenant');
        $session = $request->cookie('session');
        $csrf = $request->post('csrf');
    }

    public function show($id)
    {
        $expand = request()->query('expand');
    }

    public function update(UpdateUserRequest $req)
    {
        $email = $req->json('email');
        $routeId = $req->route('user');
        $ambiguous = $req->input('ignored');
    }
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _mounts, handler_inputs) = extract_routes(
            "PHP",
            "app/Http/Controllers/UserController.php",
            source,
            tree.root_node(),
        );
        assert!(routes.is_empty());

        let store = handler_inputs
            .iter()
            .find(|input| input.handler_name == "store")
            .expect("store handler inputs");
        for (name, location) in [
            ("email", "json"),
            ("timezone", "json"),
            ("source", "query"),
            ("X-Tenant", "header"),
            ("session", "cookie"),
            ("csrf", "form"),
        ] {
            assert!(store
                .parameters
                .iter()
                .any(|parameter| { parameter.name == name && parameter.location == location }));
        }

        let show = handler_inputs
            .iter()
            .find(|input| input.handler_name == "show")
            .expect("show handler inputs");
        assert!(show
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "expand" && parameter.location == "query" }));

        let update = handler_inputs
            .iter()
            .find(|input| input.handler_name == "update")
            .expect("update handler inputs");
        assert!(update
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "email" && parameter.location == "json" }));
        assert!(update
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "user" && parameter.location == "path" }));
        assert!(!update
            .parameters
            .iter()
            .any(|parameter| parameter.name == "ignored"));
    }
    #[test]
    fn applies_static_laravel_resource_parameter_overrides() {
        let source = r#"<?php
use Illuminate\Support\Facades\Route;
use App\Http\Controllers\PersonController;

Route::apiResource('/people', PersonController::class)
    ->parameters(['people' => 'member']);
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes("PHP", "routes/api.php", source, tree.root_node());

        assert!(routes.iter().any(|route| {
            route.framework == "laravel"
                && route.http_method == "GET"
                && route.path_template == "/people/{member}"
                && route
                    .parameters
                    .iter()
                    .any(|parameter| parameter.name == "member" && parameter.location == "path")
        }));
        assert!(routes.iter().any(|route| {
            route.framework == "laravel"
                && route.http_method == "PATCH"
                && route.path_template == "/people/{member}"
        }));
        assert!(!routes
            .iter()
            .any(|route| route.path_template == "/people/{person}"));
    }

    #[test]
    fn skips_laravel_resource_expansion_when_parameter_override_is_dynamic() {
        let source = r#"<?php
use Illuminate\Support\Facades\Route;
use App\Http\Controllers\PersonController;

Route::resource('/people', PersonController::class)
    ->parameters($resourceParameters);
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes("PHP", "routes/web.php", source, tree.root_node());

        assert!(!routes.iter().any(|route| {
            route.framework == "laravel" && route.path_template.starts_with("/people")
        }));
    }

    #[test]
    fn expands_laravel_resource_and_api_resource_routes() {
        let source = r#"<?php
use Illuminate\Support\Facades\Route;

Route::prefix('api')->group(function () {
    Route::resource('/photos', PhotoController::class);
    Route::apiResource('/categories', CategoryController::class);
});
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _mounts, _handler_inputs) =
            extract_routes("PHP", "routes/api.php", source, tree.root_node());

        for (method, path) in [
            ("GET", "/api/photos"),
            ("POST", "/api/photos"),
            ("GET", "/api/photos/create"),
            ("GET", "/api/photos/{photo}"),
            ("GET", "/api/photos/{photo}/edit"),
            ("PUT", "/api/photos/{photo}"),
            ("PATCH", "/api/photos/{photo}"),
            ("DELETE", "/api/photos/{photo}"),
            ("GET", "/api/categories"),
            ("POST", "/api/categories"),
            ("GET", "/api/categories/{category}"),
            ("PUT", "/api/categories/{category}"),
            ("PATCH", "/api/categories/{category}"),
            ("DELETE", "/api/categories/{category}"),
        ] {
            assert!(
                routes.iter().any(|route| {
                    route.framework == "laravel"
                        && route.http_method == method
                        && route.path_template == path
                }),
                "missing {method} {path}: {routes:?}"
            );
        }
        assert!(!routes.iter().any(|route| {
            route.path_template == "/api/categories/create"
                || route.path_template == "/api/categories/{category}/edit"
        }));
        let photo_store = routes
            .iter()
            .find(|route| route.http_method == "POST" && route.path_template == "/api/photos")
            .expect("photo store route");
        assert_eq!(
            photo_store.handler_name.as_deref(),
            Some("PhotoController.store")
        );
        let photo_update = routes
            .iter()
            .find(|route| {
                route.http_method == "PATCH" && route.path_template == "/api/photos/{photo}"
            })
            .expect("photo update route");
        assert_eq!(
            photo_update.handler_name.as_deref(),
            Some("PhotoController.update")
        );
    }

    #[test]
    fn composes_nested_laravel_route_group_prefixes() {
        let source = r#"<?php
use Illuminate\Support\Facades\Route;

Route::prefix('api')->group(function () {
    Route::middleware('auth')->prefix('v1')->group(function () {
        Route::get('/users/{id}', [UserController::class, 'show']);
    });
});
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _mounts, _handler_inputs) =
            extract_routes("PHP", "routes/api.php", source, tree.root_node());
        let route = routes
            .iter()
            .find(|route| {
                route.framework == "laravel"
                    && route.http_method == "GET"
                    && route.path_template == "/api/v1/users/{id}"
            })
            .expect("nested Laravel group route");
        assert!(route
            .parameters
            .iter()
            .any(|parameter| parameter.name == "id" && parameter.location == "path"));
    }

    #[test]
    fn composes_laravel_array_group_prefix() {
        let source = r#"<?php
Route::group(['prefix' => 'admin'], function () {
    Route::post('/users', [UserController::class, 'store']);
});
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _mounts, _handler_inputs) =
            extract_routes("PHP", "routes/web.php", source, tree.root_node());
        assert!(routes.iter().any(|route| {
            route.framework == "laravel"
                && route.http_method == "POST"
                && route.path_template == "/admin/users"
        }));
    }

    #[test]
    fn extracts_laravel_route_facade_calls() {
        let source = r#"<?php
use Illuminate\Support\Facades\Route;

Route::get('/users/{id?}', [UserController::class, 'show']);
Route::post('/login', [AuthController::class, 'login']);
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _mounts, _handler_inputs) =
            extract_routes("PHP", "routes/web.php", source, tree.root_node());
        let user = routes
            .iter()
            .find(|route| {
                route.framework == "laravel"
                    && route.http_method == "GET"
                    && route.path_template == "/users/{id?}"
            })
            .expect("laravel get route");
        assert!(user
            .parameters
            .iter()
            .any(|parameter| parameter.name == "id" && parameter.location == "path"));
        assert_eq!(user.handler_name.as_deref(), Some("UserController.show"));
        assert!(routes.iter().any(|route| {
            route.framework == "laravel"
                && route.http_method == "POST"
                && route.path_template == "/login"
        }));
    }

    #[test]
    fn promotes_only_local_untagged_go_embedded_json_struct_fields() {
        let source = r#"
package main

import "github.com/gin-gonic/gin"

type Audit struct {
    TraceID string `json:"traceId"`
    Actor string `json:"actor"`
}

type Profile struct {
    DisplayName string `json:"displayName"`
}

type CreateUser struct {
    Email string `json:"email"`
    Audit
    *Profile
}

type TaggedEmbed struct {
    Own string `json:"own"`
    Audit `json:"audit"`
}

type UnknownEmbed struct {
    Own string `json:"own"`
    ImportedPayload
}

type CycleA struct {
    A string `json:"a"`
    CycleB
}

type CycleB struct {
    B string `json:"b"`
    CycleA
}

func create(c *gin.Context) {
    var payload CreateUser
    _ = c.ShouldBindJSON(&payload)
}

func tagged(c *gin.Context) {
    var payload TaggedEmbed
    _ = c.ShouldBindJSON(&payload)
}

func unknown(c *gin.Context) {
    var payload UnknownEmbed
    _ = c.ShouldBindJSON(&payload)
}

func cyclic(c *gin.Context) {
    var payload CycleA
    _ = c.ShouldBindJSON(&payload)
}

func routes(r *gin.Engine) {
    r.POST("/users", create)
    r.PUT("/tagged", tagged)
    r.PATCH("/unknown", unknown)
    r.POST("/cycle", cyclic)
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes("Go", "main.go", source, tree.root_node());

        let create = routes
            .iter()
            .find(|route| route.http_method == "POST" && route.path_template == "/users")
            .expect("create route");
        for field in ["email", "traceId", "actor", "displayName"] {
            assert!(create
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }
        for wrapper in ["Audit", "Profile"] {
            assert!(!create
                .parameters
                .iter()
                .any(|parameter| parameter.name == wrapper));
        }

        let tagged = routes
            .iter()
            .find(|route| route.http_method == "PUT" && route.path_template == "/tagged")
            .expect("tagged route");
        assert!(tagged
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "own" && parameter.location == "json" }));
        for excluded in ["audit", "traceId", "actor"] {
            assert!(!tagged
                .parameters
                .iter()
                .any(|parameter| parameter.name == excluded));
        }

        let unknown = routes
            .iter()
            .find(|route| route.http_method == "PATCH" && route.path_template == "/unknown")
            .expect("unknown route");
        assert!(unknown
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "own" && parameter.location == "json" }));
        assert!(!unknown
            .parameters
            .iter()
            .any(|parameter| parameter.name == "ImportedPayload"));

        let cycle = routes
            .iter()
            .find(|route| route.http_method == "POST" && route.path_template == "/cycle")
            .expect("cycle route");
        assert!(cycle
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "a" && parameter.location == "json" }));
        assert!(!cycle
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "b" && parameter.location == "json" }));
    }

    #[test]
    fn maps_go_json_struct_fields_from_explicit_body_binding() {
        let source = r#"
package main

import (
    "encoding/json"
    "github.com/gin-gonic/gin"
)

type CreateUserRequest struct {
    Email string `json:"email"`
    Password string `json:"password,omitempty"`
    DisplayName string
    Ignored string `json:"-"`
    private string `json:"private"`
}

func createUser(c *gin.Context) {
    var payload CreateUserRequest
    if err := c.ShouldBindJSON(&payload); err != nil {
        return
    }
}

func decodeUser(c *gin.Context) {
    payload := CreateUserRequest{}
    if err := json.NewDecoder(c.Request.Body).Decode(&payload); err != nil {
        return
    }
}

func routes(r *gin.Engine) {
    r.POST("/users", createUser)
    r.PUT("/users/:id", decodeUser)
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, handler_inputs) = extract_routes("Go", "main.go", source, tree.root_node());

        let create = routes
            .iter()
            .find(|route| route.http_method == "POST" && route.path_template == "/users")
            .expect("create route");
        for field in ["email", "password", "DisplayName"] {
            assert!(create
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }
        assert!(!create
            .parameters
            .iter()
            .any(|parameter| parameter.name == "Ignored"));
        assert!(!create
            .parameters
            .iter()
            .any(|parameter| parameter.name == "private"));
        assert_eq!(
            create.request_content_type.as_deref(),
            Some("application/json")
        );

        let update = routes
            .iter()
            .find(|route| route.http_method == "PUT" && route.path_template == "/users/:id")
            .expect("update route");
        assert!(update
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "email" && parameter.location == "json" }));
        assert!(update
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "id" && parameter.location == "path" }));

        assert!(handler_inputs.iter().any(|input| {
            input.handler_name == "decodeUser"
                && input
                    .parameters
                    .iter()
                    .any(|parameter| parameter.name == "password" && parameter.location == "json")
        }));
    }

    #[test]
    fn does_not_infer_json_from_generic_bind_or_embedded_schema() {
        let source = r#"
package main

import "github.com/labstack/echo/v4"

type Address struct {
    City string `json:"city"`
}

type Request struct {
    Email string `json:"email"`
    Address
}

func create(c echo.Context) error {
    payload := Request{}
    return c.Bind(&payload)
}

func routes(e *echo.Echo) {
    e.POST("/users", create)
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes("Go", "echo.go", source, tree.root_node());
        let route = routes
            .iter()
            .find(|route| route.framework == "echo")
            .expect("echo");
        assert!(!route
            .parameters
            .iter()
            .any(|parameter| parameter.location == "json"));
    }
    #[test]
    fn maps_gin_typed_binding_struct_tags() {
        let source = r#"
package main

import "github.com/gin-gonic/gin"

type ListQuery struct {
    Search string `form:"q"`
    Page int `form:"page"`
    Ignored string `form:"-"`
}

type TenantHeader struct {
    Tenant string `header:"X-Tenant"`
}

type UserURI struct {
    UserID string `uri:"id"`
}

type Ambiguous struct {
    Email string `form:"email" json:"email"`
}

func show(c *gin.Context) {
    var query ListQuery
    var headers TenantHeader
    var uri UserURI
    var ambiguous Ambiguous
    _ = c.ShouldBindQuery(&query)
    _ = c.ShouldBindHeader(&headers)
    _ = c.ShouldBindUri(&uri)
    _ = c.ShouldBind(&ambiguous)
}

func routes(r *gin.Engine) {
    r.GET("/users/:id", show)
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, handler_inputs) = extract_routes("Go", "main.go", source, tree.root_node());
        let route = routes
            .iter()
            .find(|route| route.framework == "gin" && route.http_method == "GET")
            .expect("gin route");

        for field in ["q", "page"] {
            assert!(route
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "query" }));
        }
        assert!(route
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "X-Tenant" && parameter.location == "header" }));
        assert!(route
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "id" && parameter.location == "path" }));
        assert!(!route
            .parameters
            .iter()
            .any(|parameter| parameter.name == "Ignored"));
        assert!(!route
            .parameters
            .iter()
            .any(|parameter| parameter.name == "email"));

        assert!(handler_inputs.iter().any(|input| {
            input.handler_name == "show"
                && input
                    .parameters
                    .iter()
                    .any(|parameter| parameter.name == "X-Tenant" && parameter.location == "header")
        }));
    }
    #[test]
    fn maps_gin_handler_inputs_back_to_source_route() {
        let source = r#"
package main

import "github.com/gin-gonic/gin"

func showUser(c *gin.Context) {
    id := c.Param("id")
    expand := c.Query("expand")
    locale := c.DefaultQuery("locale", "en")
    token := c.GetHeader("X-Token")
    _ = id
    _ = expand
    _ = locale
    _ = token
}

func createUser(c *gin.Context) {
    email := c.PostForm("email")
    _ = email
}

func routes(r *gin.Engine) {
    r.GET("/users/:id", showUser)
    r.POST("/users", createUser)
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, handler_inputs) = extract_routes("Go", "main.go", source, tree.root_node());

        let show = routes
            .iter()
            .find(|route| route.http_method == "GET" && route.path_template == "/users/:id")
            .expect("gin GET route");
        assert_eq!(show.handler_name.as_deref(), Some("showUser"));
        assert!(show
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "id" && parameter.location == "path" }));
        assert!(show
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "expand" && parameter.location == "query" }));
        assert!(show
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "locale" && parameter.location == "query" }));
        assert!(show
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "X-Token" && parameter.location == "header" }));

        let create = routes
            .iter()
            .find(|route| route.http_method == "POST" && route.path_template == "/users")
            .expect("gin POST route");
        assert_eq!(create.handler_name.as_deref(), Some("createUser"));
        assert!(create
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "email" && parameter.location == "form" }));
        assert_eq!(
            create.request_content_type.as_deref(),
            Some("application/x-www-form-urlencoded")
        );
        assert!(handler_inputs.iter().any(|input| {
            input.handler_name == "showUser"
                && input
                    .parameters
                    .iter()
                    .any(|parameter| parameter.name == "expand" && parameter.location == "query")
        }));
    }

    #[test]
    fn maps_echo_chi_and_stdlib_handler_inputs_without_dynamic_key_guessing() {
        let echo = r#"
package main
import "github.com/labstack/echo/v4"
func login(c echo.Context) error {
    next := c.QueryParam("next")
    tenant := c.Param("tenant")
    csrf := c.FormValue("csrf")
    _ = next
    _ = tenant
    _ = csrf
    return nil
}
func routes(e *echo.Echo) { e.POST("/login/:tenant", login) }
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(echo, None).expect("tree");
        let (routes, _, _) = extract_routes("Go", "echo.go", echo, tree.root_node());
        let route = routes
            .iter()
            .find(|route| route.framework == "echo")
            .expect("echo");
        assert!(route
            .parameters
            .iter()
            .any(|parameter| parameter.name == "next" && parameter.location == "query"));
        assert!(route
            .parameters
            .iter()
            .any(|parameter| parameter.name == "csrf" && parameter.location == "form"));

        let chi = r#"
package main
import "github.com/go-chi/chi/v5"
func show(w http.ResponseWriter, r *http.Request) {
    id := chi.URLParam(r, "id")
    q := r.URL.Query().Get("q")
    _ = id
    _ = q
}
func routes(r chi.Router) { r.Get("/items/{id}", show) }
"#;
        let tree = parser.parse(chi, None).expect("tree");
        let (routes, _, _) = extract_routes("Go", "chi.go", chi, tree.root_node());
        let route = routes
            .iter()
            .find(|route| route.framework == "chi")
            .expect("chi");
        assert!(route
            .parameters
            .iter()
            .any(|parameter| parameter.name == "id" && parameter.location == "path"));
        assert!(route
            .parameters
            .iter()
            .any(|parameter| parameter.name == "q" && parameter.location == "query"));

        let stdlib = r#"
package main
import "net/http"
func user(w http.ResponseWriter, r *http.Request) {
    id := r.PathValue("id")
    q := r.URL.Query().Get("q")
    dynamic := "secret"
    _ = r.URL.Query().Get(dynamic)
    _ = id
    _ = q
}
func routes(mux *http.ServeMux) { mux.HandleFunc("GET /users/{id}", user) }
"#;
        let tree = parser.parse(stdlib, None).expect("tree");
        let (routes, _, _) = extract_routes("Go", "main.go", stdlib, tree.root_node());
        let route = routes
            .iter()
            .find(|route| route.framework == "go-stdlib")
            .expect("stdlib");
        assert!(route
            .parameters
            .iter()
            .any(|parameter| parameter.name == "id" && parameter.location == "path"));
        assert!(route
            .parameters
            .iter()
            .any(|parameter| parameter.name == "q" && parameter.location == "query"));
        assert!(!route
            .parameters
            .iter()
            .any(|parameter| parameter.name == "secret"));
    }

    #[test]
    fn extracts_go_stdlib_method_qualified_servemux_patterns_only() {
        let source = r#"
package main

import "net/http"

func routes(mux *http.ServeMux, client *http.Client) {
    mux.HandleFunc("GET /users/{id}", user)
    http.HandleFunc("POST /login", login)
    mux.HandleFunc("/health", health)
    client.Get("/not-a-server-route")
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes("Go", "main.go", source, tree.root_node());
        let user = routes
            .iter()
            .find(|route| {
                route.framework == "go-stdlib"
                    && route.http_method == "GET"
                    && route.path_template == "/users/{id}"
            })
            .expect("stdlib GET route");
        assert!(user
            .parameters
            .iter()
            .any(|parameter| parameter.name == "id" && parameter.location == "path"));
        assert!(routes.iter().any(|route| {
            route.framework == "go-stdlib"
                && route.http_method == "POST"
                && route.path_template == "/login"
        }));
        assert!(!routes.iter().any(|route| route.path_template == "/health"));
        assert!(!routes
            .iter()
            .any(|route| route.path_template == "/not-a-server-route"));
    }

    #[test]
    fn extracts_gin_routes_and_nested_groups() {
        let source = r#"
package main

import "github.com/gin-gonic/gin"

func main() {
    r := gin.Default()
    api := r.Group("/api")
    v1 := api.Group("/v1")
    v1.GET("/users/:id", showUser)
    v1.POST(`/users`, createUser)
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, mounts, _handler_inputs) =
            extract_routes("Go", "main.go", source, tree.root_node());
        let get = routes
            .iter()
            .find(|route| {
                route.framework == "gin"
                    && route.http_method == "GET"
                    && route.path_template == "/api/v1/users/:id"
            })
            .expect("gin GET route");
        assert!(get
            .parameters
            .iter()
            .any(|parameter| parameter.name == "id" && parameter.location == "path"));
        assert!(routes.iter().any(|route| {
            route.framework == "gin"
                && route.http_method == "POST"
                && route.path_template == "/api/v1/users"
        }));
        assert!(mounts.iter().any(|mount| {
            mount.framework == "gin"
                && mount.parent_router == "r"
                && mount.mounted_binding == "api"
                && mount.prefix == "/api"
        }));
    }

    #[test]
    fn extracts_echo_and_chi_static_routes_without_generic_go_false_positives() {
        let echo = r#"
package main
import "github.com/labstack/echo/v4"
func routes(e *echo.Echo) {
    e.GET("/health", health)
    e.Add("POST", "/login", login)
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_go::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(echo, None).expect("tree");
        let (routes, _, _) = extract_routes("Go", "echo.go", echo, tree.root_node());
        assert!(routes.iter().any(|route| {
            route.framework == "echo"
                && route.http_method == "GET"
                && route.path_template == "/health"
        }));
        assert!(routes.iter().any(|route| {
            route.framework == "echo"
                && route.http_method == "POST"
                && route.path_template == "/login"
        }));

        let chi = r#"
package main
import "github.com/go-chi/chi/v5"
func routes(r chi.Router) {
    r.Get("/articles/{id}", show)
}
"#;
        let tree = parser.parse(chi, None).expect("tree");
        let (routes, _, _) = extract_routes("Go", "chi.go", chi, tree.root_node());
        assert!(routes.iter().any(|route| {
            route.framework == "chi"
                && route.http_method == "GET"
                && route.path_template == "/articles/{id}"
        }));

        let generic = r#"
package main
func fetch(client *Client) {
    client.Get("/not-a-server-route")
}
"#;
        let tree = parser.parse(generic, None).expect("tree");
        let (routes, _, _) = extract_routes("Go", "client.go", generic, tree.root_node());
        assert!(routes.is_empty());
    }

    #[test]
    fn honors_multiline_serde_container_and_field_attributes() {
        let source = r#"
use axum::{routing::post, Json, Router};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(
    rename_all = "camelCase"
)]
struct CreateUser {
    display_name: String,
    #[serde(
        rename = "emailAddress"
    )]
    email_address: String,
    #[serde(
        skip
    )]
    internal_note: String,
    #[serde(
        flatten
    )]
    metadata: Metadata,
}

#[derive(Deserialize)]
struct Metadata {
    trace_id: String,
}

async fn create(Json(_body): Json<CreateUser>) {}

fn app() -> Router {
    Router::new().route("/users", post(create))
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes("Rust", "src/main.rs", source, tree.root_node());
        let route = routes
            .iter()
            .find(|route| route.framework == "axum" && route.http_method == "POST")
            .expect("axum route");

        for field in ["displayName", "emailAddress", "trace_id"] {
            assert!(route
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }
        for excluded in ["display_name", "email_address", "internalNote", "metadata"] {
            assert!(!route
                .parameters
                .iter()
                .any(|parameter| parameter.name == excluded));
        }
    }

    #[test]
    fn serde_flatten_merges_local_fields_and_preserves_unknown_or_cyclic_own_fields() {
        let source = r#"
use axum::{routing::{post, put, patch}, Json, Router};
use serde::Deserialize;

#[derive(Deserialize)]
struct Audit {
    #[serde(rename = "traceId")]
    trace_id: String,
    actor: String,
}

#[derive(Deserialize)]
struct CreateUser {
    email: String,
    #[serde(flatten)]
    audit: Audit,
}

#[derive(Deserialize)]
struct ExternalWrap {
    own: String,
    #[serde(flatten)]
    external: ImportedPayload,
}

#[derive(Deserialize)]
struct CycleA {
    a: String,
    #[serde(flatten)]
    b: CycleB,
}

#[derive(Deserialize)]
struct CycleB {
    b: String,
    #[serde(flatten)]
    a: CycleA,
}

async fn create(Json(_body): Json<CreateUser>) {}
async fn update(Json(_body): Json<ExternalWrap>) {}
async fn patch(Json(_body): Json<CycleA>) {}

fn app() -> Router {
    Router::new()
        .route("/users", post(create))
        .route("/users/{id}", put(update).patch(patch))
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes("Rust", "src/main.rs", source, tree.root_node());

        let create = routes
            .iter()
            .find(|route| route.http_method == "POST" && route.path_template == "/users")
            .expect("create route");
        for field in ["email", "traceId", "actor"] {
            assert!(create
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }
        assert!(!create
            .parameters
            .iter()
            .any(|parameter| parameter.name == "audit"));

        let update = routes
            .iter()
            .find(|route| route.http_method == "PUT" && route.path_template == "/users/{id}")
            .expect("update route");
        assert!(update
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "own" && parameter.location == "json" }));
        for unknown in ["external", "traceId", "actor"] {
            assert!(!update
                .parameters
                .iter()
                .any(|parameter| parameter.name == unknown));
        }

        let patch = routes
            .iter()
            .find(|route| route.http_method == "PATCH" && route.path_template == "/users/{id}")
            .expect("patch route");
        assert!(patch
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "a" && parameter.location == "json" }));
        assert!(!patch
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "b" && parameter.location == "json" }));
    }

    #[test]
    fn honors_serde_rename_all_with_field_override_for_rust_extractors() {
        let source = r#"
use axum::{routing::post, Json, Router};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateUser {
    display_name: String,
    account_id: String,
    #[serde(rename = "email_address")]
    email: String,
}

async fn create(Json(_body): Json<CreateUser>) {}

fn app() -> Router {
    Router::new().route("/users", post(create))
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes("Rust", "src/main.rs", source, tree.root_node());
        let route = routes
            .iter()
            .find(|route| route.framework == "axum" && route.http_method == "POST")
            .expect("axum route");
        for field in ["displayName", "accountId", "email_address"] {
            assert!(route
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }
        assert!(!route
            .parameters
            .iter()
            .any(|parameter| parameter.name == "display_name"));
        assert!(!route
            .parameters
            .iter()
            .any(|parameter| parameter.name == "account_id"));
    }
    #[test]
    fn resolves_local_serde_transparent_struct_wrappers_conservatively() {
        let source = r#"
use axum::{routing::post, Json, Router};
use serde::Deserialize;

#[derive(Deserialize)]
struct Payload {
    email: String,
    #[serde(rename = "displayName")]
    display_name: String,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct Wrapped(Payload);

#[derive(Deserialize)]
#[serde(transparent)]
struct DoubleWrapped(Box<Wrapped>);

#[derive(Deserialize)]
#[serde(transparent)]
struct NamedWrapped {
    value: Payload,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct ExternalWrapped(ImportedPayload);

#[derive(Deserialize)]
#[serde(transparent)]
struct CycleA(CycleB);

#[derive(Deserialize)]
#[serde(transparent)]
struct CycleB(CycleA);

#[derive(Deserialize)]
struct PlainTuple(Payload);

async fn wrapped(Json(_body): Json<Wrapped>) {}
async fn double_wrapped(Json(_body): Json<DoubleWrapped>) {}
async fn named_wrapped(Json(_body): Json<NamedWrapped>) {}
async fn external(Json(_body): Json<ExternalWrapped>) {}
async fn cycle(Json(_body): Json<CycleA>) {}
async fn plain(Json(_body): Json<PlainTuple>) {}

fn app() -> Router {
    Router::new()
        .route("/wrapped", post(wrapped))
        .route("/double", post(double_wrapped))
        .route("/named", post(named_wrapped))
        .route("/external", post(external))
        .route("/cycle", post(cycle))
        .route("/plain", post(plain))
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes("Rust", "src/main.rs", source, tree.root_node());

        for path in ["/wrapped", "/double", "/named"] {
            let route = routes
                .iter()
                .find(|route| route.http_method == "POST" && route.path_template == path)
                .expect("transparent route");
            for field in ["email", "displayName"] {
                assert!(route
                    .parameters
                    .iter()
                    .any(|parameter| { parameter.name == field && parameter.location == "json" }));
            }
            assert!(!route
                .parameters
                .iter()
                .any(|parameter| parameter.name == "value"));
        }

        for path in ["/external", "/cycle", "/plain"] {
            let route = routes
                .iter()
                .find(|route| route.http_method == "POST" && route.path_template == path)
                .expect("conservative route");
            assert!(!route.parameters.iter().any(|parameter| {
                parameter.location == "json"
                    && matches!(parameter.name.as_str(), "email" | "displayName" | "value")
            }));
        }
    }

    #[test]
    fn uses_serde_deserialize_direction_for_request_field_names() {
        let source = r#"
use axum::{routing::post, Json, Router};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(
    rename_all(
        serialize = "snake_case",
        deserialize = "camelCase"
    )
)]
struct CreateUser {
    display_name: String,
    #[serde(rename(serialize = "email_out", deserialize = "incomingEmail"))]
    email: String,
    #[serde(rename(serialize = "account_out"))]
    account_id: String,
    #[serde(
        rename(
            serialize = "token_out",
            deserialize = "requestToken"
        )
    )]
    token: String,
}

async fn create(Json(_body): Json<CreateUser>) {}

fn app() -> Router {
    Router::new().route("/users", post(create))
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes("Rust", "src/main.rs", source, tree.root_node());
        let route = routes
            .iter()
            .find(|route| route.framework == "axum" && route.http_method == "POST")
            .expect("axum route");

        for field in ["displayName", "incomingEmail", "accountId", "requestToken"] {
            assert!(route
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }

        for excluded in [
            "display_name",
            "snake_case",
            "email",
            "email_out",
            "account_id",
            "account_out",
            "token",
            "token_out",
        ] {
            assert!(!route
                .parameters
                .iter()
                .any(|parameter| parameter.name == excluded));
        }
    }

    #[test]
    fn maps_static_serde_field_aliases_without_guessing_dynamic_values() {
        let source = r#"
use axum::{routing::post, Json, Router};
use serde::Deserialize;

const DYNAMIC_ALIAS: &str = "runtimeAlias";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateUser {
    #[serde(alias = "legacyDisplayName", alias = "skipLegacy", alias = "flattenLegacy")]
    display_name: String,
    #[serde(rename = "emailAddress", alias = "email", alias = "legacy_email")]
    primary_email: String,
    #[serde(alias = DYNAMIC_ALIAS)]
    dynamic_name: String,
    #[serde(skip, alias = "ignoredAlias")]
    internal_note: String,
    #[serde(skip_deserializing, alias = "ignoredDeserializeAlias")]
    incoming_blocked: String,
    #[serde(skip_serializing, alias = "acceptedInputAlias")]
    write_only: String,
    #[serde(
        alias = "legacyTraceId",
        alias = "trace"
    )]
    trace_id: String,
}

async fn create(Json(_body): Json<CreateUser>) {}

fn app() -> Router {
    Router::new().route("/users", post(create))
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes("Rust", "src/main.rs", source, tree.root_node());
        let route = routes
            .iter()
            .find(|route| route.framework == "axum" && route.http_method == "POST")
            .expect("axum route");

        for field in [
            "displayName",
            "legacyDisplayName",
            "skipLegacy",
            "flattenLegacy",
            "emailAddress",
            "email",
            "legacy_email",
            "dynamicName",
            "writeOnly",
            "acceptedInputAlias",
            "traceId",
            "legacyTraceId",
            "trace",
        ] {
            assert!(route
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }

        for excluded in [
            "display_name",
            "primary_email",
            "runtimeAlias",
            "ignoredAlias",
            "internalNote",
            "incomingBlocked",
            "ignoredDeserializeAlias",
            "trace_id",
        ] {
            assert!(!route
                .parameters
                .iter()
                .any(|parameter| parameter.name == excluded));
        }
    }

    #[test]
    fn unwraps_only_transparent_rust_extractor_wrappers() {
        let source = r#"
use axum::{extract::Query, routing::{get, post, put, patch}, Json, Router};
use serde::Deserialize;

#[derive(Deserialize)]
struct Filters {
    q: String,
    page: usize,
}

#[derive(Deserialize)]
struct Payload {
    email: String,
}

async fn list(Query(_filters): Query<Option<Box<Filters>>>) {}
async fn create(Json(_body): Json<Box<Payload>>) {}
async fn vector(Json(_body): Json<Vec<Payload>>) {}
async fn tuple(Json(_body): Json<(Payload, Payload)>) {}
async fn result(Json(_body): Json<Result<Payload, String>>) {}

fn app() -> Router {
    Router::new()
        .route("/users", get(list))
        .route("/users", post(create))
        .route("/vector", put(vector))
        .route("/tuple", patch(tuple))
        .route("/result", post(result))
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes("Rust", "src/main.rs", source, tree.root_node());

        let list = routes
            .iter()
            .find(|route| route.http_method == "GET" && route.path_template == "/users")
            .expect("list route");
        for field in ["q", "page"] {
            assert!(list
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "query" }));
        }

        let create = routes
            .iter()
            .find(|route| route.http_method == "POST" && route.path_template == "/users")
            .expect("create route");
        assert!(create
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "email" && parameter.location == "json" }));

        for path in ["/vector", "/tuple", "/result"] {
            let route = routes
                .iter()
                .find(|route| route.path_template == path)
                .expect("opaque wrapper route");
            assert!(!route
                .parameters
                .iter()
                .any(|parameter| { matches!(parameter.name.as_str(), "email" | "q" | "page") }));
        }
    }

    #[test]
    fn maps_axum_typed_extractors_and_static_header_keys_to_routes() {
        let source = r#"
use axum::{
    extract::{Path, Query},
    http::HeaderMap,
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct ListQuery {
    #[serde(rename = "pageSize")]
    page_size: usize,
    q: String,
}

#[derive(Deserialize)]
struct CreateUser {
    email: String,
    #[serde(rename = "displayName")]
    display_name: String,
    #[serde(skip)]
    ignored: String,
}

async fn list(Query(_query): Query<ListQuery>, headers: HeaderMap) {
    let _ = headers.get("X-Tenant");
}

async fn update(Path(_id): Path<String>, Json(_body): Json<CreateUser>) {}

fn app() -> Router {
    Router::new()
        .route("/users", get(list))
        .route("/users/{id}", post(update))
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, handler_inputs) =
            extract_routes("Rust", "src/main.rs", source, tree.root_node());

        let list = routes
            .iter()
            .find(|route| route.http_method == "GET" && route.path_template == "/users")
            .expect("axum list route");
        assert_eq!(list.handler_name.as_deref(), Some("list"));
        assert!(list
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "pageSize" && parameter.location == "query" }));
        assert!(list
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "q" && parameter.location == "query" }));
        assert!(list
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "X-Tenant" && parameter.location == "header" }));

        let update = routes
            .iter()
            .find(|route| route.http_method == "POST" && route.path_template == "/users/{id}")
            .expect("axum update route");
        assert_eq!(update.handler_name.as_deref(), Some("update"));
        assert!(update
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "id" && parameter.location == "path" }));
        assert!(update
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "email" && parameter.location == "json" }));
        assert!(update
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "displayName" && parameter.location == "json" }));
        assert!(!update
            .parameters
            .iter()
            .any(|parameter| parameter.name == "ignored"));
        assert_eq!(
            update.request_content_type.as_deref(),
            Some("application/json")
        );

        assert!(handler_inputs.iter().any(|input| {
            input.handler_name == "list"
                && input
                    .parameters
                    .iter()
                    .any(|parameter| parameter.name == "X-Tenant" && parameter.location == "header")
        }));
    }

    #[test]
    fn maps_actix_form_and_rocket_json_query_inputs() {
        let actix = r#"
use actix_web::{post, web};
use serde::Deserialize;

#[derive(Deserialize)]
struct LoginForm {
    email: String,
    csrf: String,
}

#[post("/login")]
async fn login(form: web::Form<LoginForm>) {
    let _ = form;
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(actix, None).expect("tree");
        let (routes, _, _) = extract_routes("Rust", "src/actix.rs", actix, tree.root_node());
        let login = routes
            .iter()
            .find(|route| route.framework == "actix-web")
            .expect("actix route");
        assert_eq!(login.handler_name.as_deref(), Some("login"));
        assert!(login
            .parameters
            .iter()
            .any(|parameter| parameter.name == "email" && parameter.location == "form"));
        assert!(login
            .parameters
            .iter()
            .any(|parameter| parameter.name == "csrf" && parameter.location == "form"));
        assert_eq!(
            login.request_content_type.as_deref(),
            Some("application/x-www-form-urlencoded")
        );

        let rocket = r#"
use rocket::{get, post};
use rocket::serde::json::Json;
use serde::Deserialize;

#[derive(Deserialize)]
struct CreateItem {
    name: String,
}

#[get("/search?<page>&<q>")]
fn search(page: usize, q: &str) {
    let _ = (page, q);
}

#[post("/items")]
fn create(body: Json<CreateItem>) {
    let _ = body;
}
"#;
        let tree = parser.parse(rocket, None).expect("tree");
        let (routes, _, _) = extract_routes("Rust", "src/rocket.rs", rocket, tree.root_node());
        let search = routes
            .iter()
            .find(|route| route.framework == "rocket" && route.http_method == "GET")
            .expect("rocket search route");
        assert_eq!(search.path_template, "/search");
        assert!(search
            .parameters
            .iter()
            .any(|parameter| parameter.name == "page" && parameter.location == "query"));
        assert!(search
            .parameters
            .iter()
            .any(|parameter| parameter.name == "q" && parameter.location == "query"));

        let create = routes
            .iter()
            .find(|route| route.framework == "rocket" && route.http_method == "POST")
            .expect("rocket create route");
        assert_eq!(create.handler_name.as_deref(), Some("create"));
        assert!(create
            .parameters
            .iter()
            .any(|parameter| parameter.name == "name" && parameter.location == "json"));
        assert_eq!(
            create.request_content_type.as_deref(),
            Some("application/json")
        );
    }
    #[test]
    fn extracts_actix_and_rocket_attribute_routes() {
        let actix = r#"
use actix_web::{get, post};

#[get("/users/{id}")]
async fn user() {}

#[post("/login")]
async fn login() {}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(actix, None).expect("tree");
        let (routes, _, _) = extract_routes("Rust", "src/main.rs", actix, tree.root_node());
        let user = routes
            .iter()
            .find(|route| {
                route.framework == "actix-web"
                    && route.http_method == "GET"
                    && route.path_template == "/users/{id}"
            })
            .expect("actix route");
        assert!(user
            .parameters
            .iter()
            .any(|parameter| parameter.name == "id" && parameter.location == "path"));
        assert!(routes.iter().any(|route| {
            route.framework == "actix-web"
                && route.http_method == "POST"
                && route.path_template == "/login"
        }));

        let rocket = r#"
use rocket::{get, post};

#[get("/health")]
fn health() {}

#[post("/items/<id>")]
fn create(id: usize) {}
"#;
        let tree = parser.parse(rocket, None).expect("tree");
        let (routes, _, _) = extract_routes("Rust", "src/routes.rs", rocket, tree.root_node());
        assert!(routes.iter().any(|route| {
            route.framework == "rocket"
                && route.http_method == "GET"
                && route.path_template == "/health"
        }));
        assert!(routes.iter().any(|route| {
            route.framework == "rocket"
                && route.http_method == "POST"
                && route.path_template == "/items/<id>"
        }));
    }

    #[test]
    fn axum_method_detection_does_not_match_handler_name_suffixes() {
        let source = r#"
use axum::{routing::post, Router};

async fn budget() {}

fn app() -> Router {
    Router::new().route("/budget", post(budget))
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes("Rust", "src/main.rs", source, tree.root_node());
        assert!(!routes.iter().any(|route| route.http_method == "GET"));
        assert!(routes.iter().any(|route| {
            route.framework == "axum"
                && route.http_method == "POST"
                && route.path_template == "/budget"
        }));
    }

    #[test]
    fn extracts_axum_static_routes_and_method_router_chain() {
        let source = r#"
use axum::{routing::{get, post}, Router};

fn app() -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/users/{id}", get(show).post(update))
}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_rust::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes("Rust", "src/main.rs", source, tree.root_node());
        assert!(routes.iter().any(|route| {
            route.framework == "axum"
                && route.http_method == "GET"
                && route.path_template == "/health"
        }));
        assert!(routes.iter().any(|route| {
            route.framework == "axum"
                && route.http_method == "GET"
                && route.path_template == "/users/{id}"
        }));
        assert!(routes.iter().any(|route| {
            route.framework == "axum"
                && route.http_method == "POST"
                && route.path_template == "/users/{id}"
        }));
    }

    #[test]
    fn maps_multiline_pydantic_fields_only_from_direct_class_body() {
        let source = r#"
from fastapi import FastAPI
from pydantic import AliasChoices, AliasPath, BaseModel, Field

app = FastAPI()

class CreateUser(BaseModel):
    display_name: str = Field(
        alias="displayName",
    )
    account_id: str = Field(
        validation_alias=AliasChoices(
            "accountId",
            "legacyAccount",
        ),
    )
    external_id: str = Field(
        validation_alias=AliasPath(
            "externalId",
        ),
    )
    annotated: str = Field(
        default="value",
        alias="annotatedField",
    )

    class Nested:
        nested_secret: str = "hidden"

    def helper(self):
        local_secret: str = "hidden"
        return local_secret

@app.post("/users")
async def create_user(payload: CreateUser):
    return {"ok": True}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes("Python", "app.py", source, tree.root_node());
        let route = routes
            .iter()
            .find(|route| route.framework == "fastapi" && route.path_template == "/users")
            .expect("fastapi route");

        for field in [
            "displayName",
            "accountId",
            "legacyAccount",
            "externalId",
            "annotatedField",
        ] {
            assert!(route
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }
        for excluded in [
            "display_name",
            "account_id",
            "external_id",
            "annotated",
            "nested_secret",
            "local_secret",
        ] {
            assert!(!route
                .parameters
                .iter()
                .any(|parameter| parameter.name == excluded));
        }
    }

    #[test]
    fn resolves_aliased_generator_imports_without_guessing_other_modules() {
        for (import, expected) in [
            (
                "from pydantic.alias_generators import to_camel as make_alias",
                "displayName",
            ),
            (
                "from pydantic.alias_generators import (\n    to_pascal as make_alias,\n)",
                "DisplayName",
            ),
            (
                "from another_module import to_camel as make_alias",
                "display_name",
            ),
        ] {
            let source = format!(
                "from pydantic import BaseModel, ConfigDict\n{import}\n\nclass Payload(BaseModel):\n    model_config = ConfigDict(alias_generator=make_alias)\n    display_name: str\n"
            );
            let mut parser = Parser::new();
            parser
                .set_language(&tree_sitter_python::LANGUAGE.into())
                .expect("language");
            let tree = parser.parse(&source, None).expect("tree");
            let models = super::pydantic_model_fields(&source, tree.root_node());
            assert_eq!(models.get("Payload"), Some(&vec![expected.to_string()]));
        }
    }

    #[test]
    fn maps_known_pydantic_alias_generator_names() {
        let source = r#"
from fastapi import FastAPI
from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel

app = FastAPI()

class CreateUser(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel)
    display_name: str
    account_id: str
    email: str = Field(alias="email_address")
    _private: str

@app.post("/users")
async def create_user(payload: CreateUser):
    return {"ok": True}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes("Python", "app.py", source, tree.root_node());
        let route = routes
            .iter()
            .find(|route| route.framework == "fastapi" && route.path_template == "/users")
            .expect("fastapi route");

        for field in ["displayName", "accountId", "email_address"] {
            assert!(route
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }
        for field in ["display_name", "account_id", "_private"] {
            assert!(!route
                .parameters
                .iter()
                .any(|parameter| parameter.name == field));
        }
    }
    #[test]
    fn maps_fastapi_parameter_and_pydantic_input_aliases() {
        let source = r#"
from fastapi import FastAPI, Query, Header, Cookie
from pydantic import AliasChoices, AliasPath, BaseModel, Field

app = FastAPI()
ALIASES = ("legacy", "current")
LOCAL_CHOICES = AliasChoices("username", "emailAddress")
LOCAL_PATH = AliasPath("externalId")
DYNAMIC_CONST = AliasChoices(*ALIASES)

class CreateUser(BaseModel):
    display_name: str = Field(alias="displayName")
    account_id: str = Field(alias="legacyAccount", validation_alias="accountId")
    ignored_choice: str = Field(validation_alias=AliasChoices("first", "second"))
    dynamic_choice: str = Field(validation_alias=AliasChoices(*ALIASES))
    single_path: str = Field(validation_alias=AliasPath("singleKey"))
    nested_path: str = Field(validation_alias=AliasPath("user", "email"))
    local_choices: str = Field(validation_alias=LOCAL_CHOICES)
    local_path: str = Field(validation_alias=LOCAL_PATH)
    local_dynamic: str = Field(validation_alias=DYNAMIC_CONST)

@app.post("/users")
async def create_user(
    payload: CreateUser,
    search_term: str = Query("", alias="q"),
    search_alt: str = Query("", validation_alias=LOCAL_CHOICES),
    dynamic_param: str = Query("", validation_alias=DYNAMIC_CONST),
    x_tenant_id: str = Header(""),
    client_header: str = Header("", validation_alias=LOCAL_PATH),
    raw_header: str = Header("", convert_underscores=False),
    session_cookie: str = Cookie("", alias="session-id"),
):
    return {"ok": True}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes("Python", "app.py", source, tree.root_node());
        let route = routes
            .iter()
            .find(|route| route.framework == "fastapi" && route.path_template == "/users")
            .expect("fastapi route");

        for field in ["displayName", "accountId"] {
            assert!(route
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }
        for field in [
            "first",
            "second",
            "singleKey",
            "username",
            "emailAddress",
            "externalId",
        ] {
            assert!(route
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "json" }));
        }
        for field in [
            "ignored_choice",
            "dynamic_choice",
            "single_path",
            "nested_path",
            "local_choices",
            "local_path",
            "local_dynamic",
            "user",
            "email",
        ] {
            assert!(!route
                .parameters
                .iter()
                .any(|parameter| parameter.name == field));
        }
        assert!(route
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "q" && parameter.location == "query" }));
        for field in ["username", "emailAddress"] {
            assert!(route
                .parameters
                .iter()
                .any(|parameter| { parameter.name == field && parameter.location == "query" }));
        }
        assert!(!route.parameters.iter().any(|parameter| {
            matches!(parameter.name.as_str(), "search_alt" | "dynamic_param")
                && parameter.location == "query"
        }));
        assert!(route.parameters.iter().any(|parameter| {
            parameter.name == "x-tenant-id" && parameter.location == "header"
        }));
        assert!(route
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "externalId" && parameter.location == "header" }));
        assert!(!route.parameters.iter().any(|parameter| {
            matches!(parameter.name.as_str(), "client_header" | "client-header")
                && parameter.location == "header"
        }));
        assert!(route
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "raw_header" && parameter.location == "header" }));
        assert!(route
            .parameters
            .iter()
            .any(|parameter| { parameter.name == "session-id" && parameter.location == "cookie" }));
    }
    #[test]
    fn preserves_explicit_trailing_slash_in_indexed_routes() {
        let source = r#"
from fastapi import FastAPI

app = FastAPI()

@app.get("/users/{id}/")
async def user(id: str):
    return {"id": id}
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _, _) = extract_routes("Python", "app.py", source, tree.root_node());
        let route = routes
            .iter()
            .find(|route| route.framework == "fastapi" && route.http_method == "GET")
            .expect("route");
        assert_eq!(route.path_template, "/users/{id}/");
    }
    #[test]
    fn extracts_fastapi_route_and_pydantic_body_fields() {
        let source = r#"
from fastapi import FastAPI, APIRouter, Query
from pydantic import BaseModel

app = FastAPI()
router = APIRouter(prefix="/api")

class LoginRequest(BaseModel):
    email: str
    password: str

@router.post("/login/{tenant}")
async def login(tenant: str, payload: LoginRequest, next: str = Query("")):
    return {"ok": True}

app.include_router(router)
"#;
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .expect("language");
        let tree = parser.parse(source, None).expect("tree");
        let (routes, _mounts, _handler_inputs) =
            extract_routes("Python", "app.py", source, tree.root_node());
        let route = routes
            .iter()
            .find(|value| value.path_template == "/api/login/{tenant}")
            .expect("route");
        assert_eq!(route.http_method, "POST");
        assert!(route
            .parameters
            .iter()
            .any(|value| value.name == "tenant" && value.location == "path"));
        assert!(route
            .parameters
            .iter()
            .any(|value| value.name == "email" && value.location == "json"));
        assert!(route
            .parameters
            .iter()
            .any(|value| value.name == "password" && value.location == "json"));
        assert!(route
            .parameters
            .iter()
            .any(|value| value.name == "next" && value.location == "query"));
    }

    // ---- Stage 6: Spring Boot + NestJS ----

    fn java_routes(source: &str) -> Vec<crate::IndexedRoute> {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .expect("java language");
        let tree = parser.parse(source, None).expect("tree");
        extract_routes("Java", "Controller.java", source, tree.root_node()).0
    }

    fn ts_routes(source: &str) -> Vec<crate::IndexedRoute> {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            .expect("ts language");
        let tree = parser.parse(source, None).expect("tree");
        extract_routes("TypeScript", "controller.ts", source, tree.root_node()).0
    }

    #[test]
    fn spring_controller_combines_class_prefix_with_method_mappings() {
        let source = r#"
@RestController
@RequestMapping("/api/users")
public class UserController {
    @GetMapping("/{id}")
    public User get(@PathVariable Long id) { return null; }

    @PostMapping
    public void create() {}

    @RequestMapping(value = "/search", method = RequestMethod.POST)
    public void search() {}
}
"#;
        let routes = java_routes(source);
        let get = routes
            .iter()
            .find(|r| r.http_method == "GET")
            .expect("GET route");
        assert_eq!(get.framework, "spring");
        assert_eq!(get.path_template, "/api/users/{id}");
        assert_eq!(get.router_name, "UserController");
        assert_eq!(get.handler_name.as_deref(), Some("get"));
        assert!(get
            .parameters
            .iter()
            .any(|p| p.name == "id" && p.location == "path"));

        let create = routes
            .iter()
            .find(|r| r.handler_name.as_deref() == Some("create"))
            .expect("create");
        assert_eq!(create.http_method, "POST");
        assert_eq!(create.path_template, "/api/users");

        let search = routes
            .iter()
            .find(|r| r.handler_name.as_deref() == Some("search"))
            .expect("search");
        assert_eq!(search.http_method, "POST");
        assert_eq!(search.path_template, "/api/users/search");
    }

    #[test]
    fn spring_plain_class_without_controller_is_not_a_route() {
        let source = r#"
public class Helper {
    public void refund(Long id) {}
}
"#;
        assert!(
            java_routes(source).is_empty(),
            "a non-controller class yields no routes"
        );
    }

    #[test]
    fn nestjs_controller_combines_prefix_with_method_decorators() {
        let source = r#"
@Controller('users')
export class UsersController {
  @Get(':id')
  findOne(@Param('id') id: string) { return id; }

  @Post()
  create() {}

  @Delete(':id')
  remove() {}
}
"#;
        let routes = ts_routes(source);
        let get = routes.iter().find(|r| r.http_method == "GET").expect("GET");
        assert_eq!(get.framework, "nestjs");
        assert_eq!(get.path_template, "/users/:id");
        assert_eq!(get.router_name, "UsersController");
        assert_eq!(get.handler_name.as_deref(), Some("findOne"));
        assert!(get
            .parameters
            .iter()
            .any(|p| p.name == "id" && p.location == "path"));

        let create = routes
            .iter()
            .find(|r| r.handler_name.as_deref() == Some("create"))
            .expect("create");
        assert_eq!(create.http_method, "POST");
        assert_eq!(create.path_template, "/users");

        let remove = routes
            .iter()
            .find(|r| r.handler_name.as_deref() == Some("remove"))
            .expect("remove");
        assert_eq!(remove.http_method, "DELETE");
        assert_eq!(remove.path_template, "/users/:id");
    }

    #[test]
    fn nestjs_non_controller_class_is_not_a_route() {
        let source = r#"
export class PlainService {
  doWork() { return 1; }
}
"#;
        assert!(
            ts_routes(source).is_empty(),
            "a class without @Controller is not a route source"
        );
    }

    fn cs_routes(source: &str) -> Vec<crate::IndexedRoute> {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_c_sharp::LANGUAGE.into())
            .expect("c# language");
        let tree = parser.parse(source, None).expect("tree");
        extract_routes("C#", "Controller.cs", source, tree.root_node()).0
    }

    #[test]
    fn aspnet_attribute_controller_combines_route_token_with_http_verbs() {
        let source = r#"
[ApiController]
[Route("api/[controller]")]
public class UsersController : ControllerBase {
    [HttpGet("{id}")]
    public IActionResult Get(int id) { return Ok(); }

    [HttpPost]
    public IActionResult Create() { return Ok(); }
}
"#;
        let routes = cs_routes(source);
        let get = routes.iter().find(|r| r.http_method == "GET").expect("GET");
        assert_eq!(get.framework, "aspnet");
        assert_eq!(get.path_template, "/api/users/{id}");
        assert_eq!(get.router_name, "UsersController");
        assert_eq!(get.handler_name.as_deref(), Some("Get"));
        assert!(get
            .parameters
            .iter()
            .any(|p| p.name == "id" && p.location == "path"));

        let create = routes
            .iter()
            .find(|r| r.handler_name.as_deref() == Some("Create"))
            .expect("create");
        assert_eq!(create.http_method, "POST");
        assert_eq!(create.path_template, "/api/users");
    }

    #[test]
    fn aspnet_minimal_api_map_methods_are_routes() {
        let source = r#"
var app = builder.Build();
app.MapGet("/health", () => "ok");
app.MapPost("/users", (User u) => Results.Ok());
app.Run();
"#;
        let routes = cs_routes(source);
        assert!(routes
            .iter()
            .any(|r| r.http_method == "GET" && r.path_template == "/health"));
        assert!(routes
            .iter()
            .any(|r| r.http_method == "POST" && r.path_template == "/users"));
    }

    #[test]
    fn aspnet_plain_class_is_not_a_route() {
        let source = r#"
public class Helper {
    public int Add(int a, int b) { return a + b; }
}
"#;
        assert!(
            cs_routes(source).is_empty(),
            "a non-controller class yields no routes"
        );
    }

    fn rb_routes(source: &str) -> Vec<crate::IndexedRoute> {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_ruby::LANGUAGE.into())
            .expect("ruby language");
        let tree = parser.parse(source, None).expect("tree");
        extract_routes("Ruby", "config/routes.rb", source, tree.root_node()).0
    }

    #[test]
    fn rails_resources_expand_with_namespace_prefix() {
        let source = r#"
Rails.application.routes.draw do
  resources :users
  namespace :admin do
    resources :reports
  end
  get '/login', to: 'sessions#new'
  root 'home#index'
end
"#;
        let routes = rb_routes(source);
        let has = |m: &str, p: &str| {
            routes
                .iter()
                .any(|r| r.http_method == m && r.path_template == p)
        };
        assert!(has("GET", "/users"), "index");
        assert!(has("POST", "/users"), "create");
        assert!(has("GET", "/users/:id"), "show");
        assert!(has("DELETE", "/users/:id"), "destroy");
        assert!(has("PATCH", "/users/:id"), "update patch");
        assert!(has("GET", "/admin/reports"), "namespaced index");
        assert!(has("DELETE", "/admin/reports/:id"), "namespaced destroy");
        assert!(has("GET", "/login"), "verb route");
        assert!(has("GET", "/"), "root");
        let show = routes
            .iter()
            .find(|r| r.http_method == "GET" && r.path_template == "/users/:id")
            .unwrap();
        assert_eq!(show.handler_name.as_deref(), Some("users#show"));
        assert!(show
            .parameters
            .iter()
            .any(|p| p.name == "id" && p.location == "path"));
    }

    #[test]
    fn rails_non_routes_ruby_file_yields_nothing() {
        // A plain Ruby file (no routes.draw) is not treated as a route source.
        let source = "class Widget\n  def price\n    get_total\n  end\nend\n";
        assert!(
            rb_routes(source).is_empty(),
            "a non-routes .rb file yields no routes"
        );
    }
}
