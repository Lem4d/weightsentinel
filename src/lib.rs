//! weightsentinel — one-binary, fail-closed security scanner and trust gate
//! for open-weight AI models (GGUF, safetensors, pickle, Hugging Face repos).

pub mod hf;
pub mod lockfile;
pub mod report;
pub mod rules;
pub mod scan;
pub mod verdict;

pub const TOOL: &str = "weightsentinel";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
