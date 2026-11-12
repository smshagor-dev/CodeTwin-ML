//! CodeTwin universal language registry (leaf crate).
//!
//! This crate holds the pure, dependency-light language detection and
//! analyzer-capability registry so every layer — `project-discovery`,
//! `source-indexer`, and `codetwin-core` — can share one detection
//! implementation without a circular dependency and without duplicating the
//! extension/shebang/content-signature tables.

pub mod registry;
