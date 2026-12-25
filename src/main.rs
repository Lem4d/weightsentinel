use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

use weightsentinel::hf::{self, RepoOptions};
use weightsentinel::lockfile;
use weightsentinel::report;
use weightsentinel::scan;
use weightsentinel::verdict::{Report, Verdict};

#[derive(Parser, Debug)]
#[command(
    name = "weightsentinel",
    version,
    about = "Fail-closed security scanner and trust gate for open-weight AI models",
    long_about = "Scans GGUF, safetensors, pickle checkpoints, ZIP archives, configs and chat templates\n\
without ever executing them, rates Hugging Face publishers, and pins artifacts in a lockfile."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Output format
    #[arg(long, global = true, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Disable ANSI colors
    #[arg(long, global = true)]
    no_color: bool,
    /// Treat INCOMPLETE as exit code 0 (CI convenience)
    #[arg(long, global = true)]
    accept_incomplete: bool,
}

#[derive(Copy, Clone, Debug, ValueEnum, PartialEq, Eq)]
enum Format {
    Text,
    Json,
    Sarif,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan local files or directories (format detected by magic bytes)
    Scan {
        /// Files or directories to scan
        paths: Vec<PathBuf>,
        /// Maximum number of files to scan per directory
        #[arg(long, default_value_t = 500)]
        max_files: usize,
    },
    /// Scan a Hugging Face repository from headers only, and rate its publisher
    Repo {
        /// Repository id, e.g. org/model-GGUF
        repo: String,
        /// Maximum number of model files to inspect remotely
        #[arg(long, default_value_t = 8)]
        max_files: usize,
        /// Only fetch metadata and small config files (no Range requests)
        #[arg(long)]
        no_remote: bool,
    },
    /// Scan well-known local model stores (Ollama, HF cache, LM Studio, ComfyUI)
    Inventory {
        #[arg(long, default_value_t = 500)]
        max_files: usize,
        /// Extra directories to include
        #[arg(long)]
        include: Vec<PathBuf>,
    },
    /// Write a lockfile pinning sha256 + verdict of each artifact
    Lock {
        paths: Vec<PathBuf>,
        #[arg(short, long, default_value = lockfile::DEFAULT_LOCK)]
        out: PathBuf,
        #[arg(long, default_value_t = 500)]
        max_files: usize,
    },
    /// Verify artifacts against a lockfile
    Verify {
        #[arg(default_value = lockfile::DEFAULT_LOCK)]
        lockfile: PathBuf,
    },
    /// List detection rules
    Rules,
    /// Run a Model Context Protocol (MCP) server over stdio for AI agents
    Mcp,
}

fn merge_into(rep: &mut Report, sub: Report) {
    rep.notes.extend(sub.notes);
    for f in sub.files {
        rep.push(f);
    }
    rep.verdict = rep.verdict.combine(sub.verdict);
}

fn emit(rep: &Report, fmt: Format, color: bool) {
    match fmt {
        Format::Text => print!("{}", report::render_text(rep, color)),
        Format::Json => println!("{}", report::render_json(rep)),
        Format::Sarif => println!("{}", report::render_sarif(rep)),
    }
}

fn exit_for(rep: &Report, accept_incomplete: bool) -> ExitCode {
    let mut code = rep.verdict.exit_code();
    if accept_incomplete && rep.verdict == Verdict::Incomplete {
        code = 0;
    }
    ExitCode::from(code as u8)
}

fn error_report(target: &str, msg: &str) -> Report {
    let mut rep = Report::new(target.to_string());
    rep.notes.push(msg.to_string());
    rep.verdict = Verdict::Error;
    rep
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let color = !cli.no_color
        && std::env::var_os("NO_COLOR").is_none()
        && std::io::stdout().is_terminal()
        && cli.format == Format::Text;

    if let Commands::Mcp = cli.command {
        return ExitCode::from(weightsentinel::mcp::serve() as u8);
    }

    if let Commands::Rules = cli.command {
        print!("{}", report::render_rules());
        return ExitCode::SUCCESS;
    }

    let rep: Report = match cli.command {
        Commands::Rules | Commands::Mcp => unreachable!(),
        Commands::Scan { paths, max_files } => {
            if paths.is_empty() {
                eprintln!("weightsentinel scan: at least one path is required");
                return ExitCode::from(1);
            }
            let target = if paths.len() == 1 {
                paths[0].display().to_string()
            } else {
                paths
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let mut rep = Report::new(target);
            for p in &paths {
                let sub = scan::scan_path(p, max_files);
                merge_into(&mut rep, sub);
            }
            rep.finalize();
            rep
        }
        Commands::Repo {
            repo,
            max_files,
            no_remote,
        } => hf::scan_repo(
            &repo,
            &RepoOptions {
                max_files,
                no_remote,
            },
        ),
        Commands::Inventory { max_files, include } => {
            let mut rep = scan::scan_known_dirs(max_files);
            for dir in include {
                let remaining = max_files.saturating_sub(rep.files.len()).max(1);
                let sub = scan::scan_path(&dir, remaining);
                rep.notes.push(format!("extra store: {}", dir.display()));
                merge_into(&mut rep, sub);
            }
            rep.finalize();
            rep
        }
        Commands::Lock {
            paths,
            out,
            max_files,
        } => {
            if paths.is_empty() {
                eprintln!("weightsentinel lock: at least one path is required");
                return ExitCode::from(1);
            }
            let lock = lockfile::build_lock(&paths, max_files);
            if let Err(e) = lockfile::write_lock(&lock, &out) {
                eprintln!("cannot write {}: {e}", out.display());
                return ExitCode::from(1);
            }
            let mut rep = Report::new(out.display().to_string());
            let mut v = Verdict::Clean;
            for e in &lock.entries {
                v = v.combine(e.verdict);
            }
            rep.verdict = v;
            rep.notes.push(format!(
                "{} artifact(s) pinned in {}",
                lock.entries.len(),
                out.display()
            ));
            for e in &lock.entries {
                let short = &e.sha256[..12.min(e.sha256.len())];
                rep.notes.push(format!(
                    "{}  {}  {}  {}",
                    e.verdict.as_str(),
                    short,
                    e.format,
                    e.path
                ));
            }
            rep
        }
        Commands::Verify { lockfile: lp } => match lockfile::verify_lock(&lp) {
            Ok(r) => r,
            Err(e) => error_report(&lp.display().to_string(), &e),
        },
    };

    emit(&rep, cli.format, color);
    if cli.format == Format::Text && rep.verdict == Verdict::Incomplete {
        eprintln!(
            "note: INCOMPLETE = checks ran but part of the artifact was not verified (use --accept-incomplete in CI to exit 0)"
        );
    }
    exit_for(&rep, cli.accept_incomplete)
}
