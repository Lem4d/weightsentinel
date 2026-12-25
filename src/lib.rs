//! # weightsentinel
//!
//! One-binary, fail-closed static security scanner and trust gate for
//! open-weight AI models: GGUF, SafeTensors, pickle checkpoints, ZIP
//! archives, configs and Jinja chat templates.
//!
//! `weightsentinel` inspects model artifacts **without ever loading or
//! executing them** and returns a [`verdict::Verdict`]:
//!
//! | Verdict | Exit code | Meaning |
//! |---|---|---|
//! | `Clean` | 0 | every check ran, nothing found |
//! | `Error` | 1 | the artifact could not be read |
//! | `Suspicious` / `Malicious` | 2 | human review needed / known attack pattern |
//! | `Incomplete` | 3 | checks ran but part of the artifact was not covered |
//!
//! ## Quick start
//!
//! ```no_run
//! use std::path::Path;
//! use weightsentinel::scan::scan_path;
//!
//! let report = scan_path(Path::new("./models"), 500);
//! println!("{} ({} file(s))", report.verdict.as_str(), report.files.len());
//! for file in &report.files {
//!     for finding in &file.findings {
//!         println!("  {} {} {}", finding.rule, finding.severity.label(), finding.message);
//!     }
//! }
//! ```
//!
//! Remote pre-flight of a Hugging Face repository (headers only, no weights
//! downloaded):
//!
//! ```no_run
//! use weightsentinel::hf::{scan_repo, RepoOptions};
//!
//! let report = scan_repo("org/model-GGUF", &RepoOptions::default());
//! println!("{}", report.verdict.as_str());
//! if let Some(reputation) = &report.reputation {
//!     println!("publisher grade {} — {}/100", reputation.grade, reputation.score);
//! }
//! ```
//!
//! ## Modules
//!
//! * [`scan`] — magic-byte format detection and the GGUF, SafeTensors, pickle,
//!   ZIP and config/template engines
//! * [`hf`] — Hugging Face client, HTTP Range header scan, publisher reputation
//! * [`rules`] — dangerous callable table, template/text heuristics, payload signatures
//! * [`lockfile`] — SHA-256 lock / verify to detect post-scan swaps
//! * [`mcp`] — Model Context Protocol server over stdio for AI agents
//! * [`report`] — text (ANSI), JSON and SARIF 2.1.0 renderers, rule catalogue
//! * [`verdict`] — [`verdict::Finding`], [`verdict::FileReport`], [`verdict::Report`]
//!
//! ## Guarantees
//!
//! * **No execution.** Pickle files are disassembled by a static opcode
//!   interpreter; templates are scanned as text and never rendered.
//! * **Bounded work.** Every length read from a file is capped, so a hostile
//!   header cannot allocate unbounded memory.
//! * **Fail closed.** A file is `Clean` only when every check ran on the
//!   whole artifact; anything skipped yields `Incomplete`.

pub mod hf;
pub mod lockfile;
pub mod mcp;
pub mod report;
pub mod rules;
pub mod scan;
pub mod verdict;

/// Crate name, used in reports and lockfiles.
pub const TOOL: &str = "weightsentinel";

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
