use std::{collections::BTreeSet, fs, path::Path};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use walkdir::WalkDir;

#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("project root does not exist: {0}")]
    MissingRoot(String),
    #[error("project root is not a directory: {0}")]
    NotDirectory(String),
    #[error("project discovery could not enumerate all directories: {0}")]
    Traversal(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ProjectProfile {
    pub languages: Vec<String>,
    pub frameworks: Vec<String>,
    pub package_managers: Vec<String>,
    pub build_systems: Vec<String>,
    pub test_frameworks: Vec<String>,
    pub databases: Vec<String>,
    pub ci_providers: Vec<String>,
    pub project_kinds: Vec<String>,
}

pub fn discover_project(root: impl AsRef<Path>) -> Result<ProjectProfile, DiscoveryError> {
    let root = root.as_ref();
    if !root.exists() {
        return Err(DiscoveryError::MissingRoot(root.display().to_string()));
    }
    if !root.is_dir() {
        return Err(DiscoveryError::NotDirectory(root.display().to_string()));
    }

    let mut languages = BTreeSet::new();
    let mut frameworks = BTreeSet::new();
    let mut package_managers = BTreeSet::new();
    let mut build_systems = BTreeSet::new();
    let mut test_frameworks = BTreeSet::new();
    let mut databases = BTreeSet::new();
    let mut ci_providers = BTreeSet::new();
    let mut project_kinds = BTreeSet::new();

    // Traverse the entire source tree, not an arbitrary five-directory depth.
    // Prune generated folders before descent to avoid enumerating vendor trees.
    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            let relative = entry.path().strip_prefix(root).unwrap_or(entry.path());
            !should_skip(relative)
        })
    {
        let entry = entry.map_err(|error| DiscoveryError::Traversal(error.to_string()))?;
        let path = entry.path();
        if path.is_file() {
            detect_language(path, &mut languages);
            detect_marker(
                root,
                path,
                &mut frameworks,
                &mut package_managers,
                &mut build_systems,
                &mut test_frameworks,
                &mut databases,
                &mut ci_providers,
                &mut project_kinds,
            );
        }
    }

    Ok(ProjectProfile {
        languages: languages.into_iter().collect(),
        frameworks: frameworks.into_iter().collect(),
        package_managers: package_managers.into_iter().collect(),
        build_systems: build_systems.into_iter().collect(),
        test_frameworks: test_frameworks.into_iter().collect(),
        databases: databases.into_iter().collect(),
        ci_providers: ci_providers.into_iter().collect(),
        project_kinds: project_kinds.into_iter().collect(),
    })
}

fn should_skip(path: &Path) -> bool {
    path.components().any(|part| {
        matches!(
            part.as_os_str().to_str(),
            Some(".git" | "node_modules" | "target" | ".venv" | "dist" | "build")
        )
    })
}

fn detect_language(path: &Path, languages: &mut BTreeSet<String>) {
    // Universal registry: recognizes 60+ languages (by extension and well-known
    // file name) and records unrecognized files explicitly as "Unknown" instead
    // of silently dropping them. The old nine-language limit is gone; the richer
    // shebang/content-signature detection runs during indexing.
    let path_str = path.to_string_lossy();
    let detection = codetwin_lang::registry::detect_by_path(&path_str);
    languages.insert(detection.language);
}

#[allow(clippy::too_many_arguments)]
fn detect_marker(
    root: &Path,
    path: &Path,
    frameworks: &mut BTreeSet<String>,
    package_managers: &mut BTreeSet<String>,
    build_systems: &mut BTreeSet<String>,
    test_frameworks: &mut BTreeSet<String>,
    databases: &mut BTreeSet<String>,
    ci_providers: &mut BTreeSet<String>,
    project_kinds: &mut BTreeSet<String>,
) {
    let file_name = path
        .file_name()
        .and_then(|v| v.to_str())
        .unwrap_or_default();
    let relative = path
        .strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/");

    match file_name {
        "package.json" => {
            package_managers.insert("npm-compatible".into());
            project_kinds.insert("JavaScript/TypeScript application".into());
            if let Ok(text) = fs::read_to_string(path) {
                for (needle, label) in [
                    ("\"react\"", "React"),
                    ("\"next\"", "Next.js"),
                    ("\"vite\"", "Vite"),
                ] {
                    if text.contains(needle) {
                        frameworks.insert(label.into());
                    }
                }
                for (needle, label) in [
                    ("\"vitest\"", "Vitest"),
                    ("\"jest\"", "Jest"),
                    ("\"playwright\"", "Playwright"),
                    ("\"cypress\"", "Cypress"),
                ] {
                    if text.contains(needle) {
                        test_frameworks.insert(label.into());
                    }
                }
                for (needle, label) in [
                    ("\"prisma\"", "Prisma"),
                    ("\"@prisma/client\"", "Prisma"),
                    ("\"drizzle", "Drizzle"),
                    ("\"sequelize\"", "Sequelize"),
                    ("\"typeorm\"", "TypeORM"),
                ] {
                    if text.contains(needle) {
                        databases.insert(label.into());
                    }
                }
            }
        }
        "pnpm-lock.yaml" | "pnpm-workspace.yaml" => {
            package_managers.insert("pnpm".into());
        }
        "yarn.lock" => {
            package_managers.insert("Yarn".into());
        }
        "Cargo.toml" => {
            build_systems.insert("Cargo".into());
            project_kinds.insert("Rust".into());
        }
        "pyproject.toml" | "requirements.txt" => {
            project_kinds.insert("Python".into());
        }
        "go.mod" => {
            build_systems.insert("Go modules".into());
            project_kinds.insert("Go".into());
        }
        "composer.json" => {
            package_managers.insert("Composer".into());
            project_kinds.insert("PHP".into());
        }
        "CMakeLists.txt" => {
            build_systems.insert("CMake".into());
        }
        "Makefile" => {
            build_systems.insert("Make".into());
        }
        "Dockerfile" | "docker-compose.yml" | "docker-compose.yaml" => {
            project_kinds.insert("Containerized".into());
        }
        "schema.prisma" => {
            databases.insert("Prisma".into());
        }
        _ => {}
    }

    if relative.starts_with(".github/workflows/")
        && (relative.ends_with(".yml") || relative.ends_with(".yaml"))
    {
        ci_providers.insert("GitHub Actions".into());
    }
}

#[cfg(test)]
mod tests {
    use super::discover_project;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn detects_source_beyond_legacy_five_directory_depth() {
        let dir = tempdir().expect("directory");
        let mut nested = dir.path().to_path_buf();
        for _ in 0..7 {
            nested.push("nested");
            fs::create_dir_all(&nested).expect("nested");
        }
        fs::write(nested.join("service.py"), "print('hello')").expect("source");
        let profile = discover_project(dir.path()).expect("discover");
        assert!(profile
            .languages
            .iter()
            .any(|language| language == "Python"));
    }

    #[test]
    fn discovers_stack_from_real_files() {
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join("package.json"), r#"{"dependencies":{"react":"1","@prisma/client":"1"},"devDependencies":{"vitest":"1","vite":"1"}}"#).expect("package");
        fs::write(dir.path().join("pnpm-lock.yaml"), "lockfileVersion: 9").expect("lock");
        fs::write(dir.path().join("main.ts"), "export const x = 1").expect("ts");
        fs::create_dir_all(dir.path().join(".github/workflows")).expect("workflows");
        fs::write(dir.path().join(".github/workflows/ci.yml"), "name: CI").expect("ci");

        let profile = discover_project(dir.path()).expect("discover");
        assert!(profile.languages.contains(&"TypeScript".into()));
        assert!(profile.frameworks.contains(&"React".into()));
        assert!(profile.frameworks.contains(&"Vite".into()));
        assert!(profile.package_managers.contains(&"pnpm".into()));
        assert!(profile.test_frameworks.contains(&"Vitest".into()));
        assert!(profile.databases.contains(&"Prisma".into()));
        assert!(profile.ci_providers.contains(&"GitHub Actions".into()));
    }

    #[test]
    fn detects_many_languages_and_records_unknown() {
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join("model.rb"), "class A; end").expect("rb");
        fs::write(dir.path().join("Token.sol"), "contract T {}").expect("sol");
        fs::write(dir.path().join("main.go"), "package main").expect("go");
        fs::write(dir.path().join("kernel.asm"), "mov eax, 1").expect("asm");
        fs::write(dir.path().join("mystery.qqq"), "???").expect("unknown");

        let profile = discover_project(dir.path()).expect("discover");
        // Languages far beyond the old nine are now recognized...
        for language in ["Ruby", "Solidity", "Go", "Assembly"] {
            assert!(
                profile.languages.contains(&language.to_string()),
                "expected {language} in {:?}",
                profile.languages
            );
        }
        // ...and unrecognized files are recorded, not silently dropped.
        assert!(
            profile.languages.contains(&"Unknown".to_string()),
            "unknown-language files must be visible: {:?}",
            profile.languages
        );
    }
}
