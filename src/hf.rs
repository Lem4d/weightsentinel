//! Hugging Face Hub client: repo metadata, publisher reputation signals and
//! header-only remote scanning with HTTP Range requests (weights never
//! downloaded).

use std::io::{Cursor, Read};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::scan::config;
use crate::scan::{gguf, safetensors};
use crate::verdict::{FileReport, Finding, Impact, Report, Reputation, Severity, Signal, Verdict};

pub const PREFIX_BYTES: u64 = 8 << 20;
pub const MAX_PREFIX_BYTES: u64 = 96 << 20;
const MAX_SMALL_FILE: u64 = 4 << 20;

const KNOWN_PUBLISHERS: &[&str] = &[
    "mradermacher",
    "bartowski",
    "lmstudio-community",
    "huihui-ai",
    "unsloth",
    "maziyarpanahi",
    "thebloke",
    "quantfactory",
    "ggml-org",
    "gguf-org",
    "qwen",
    "meta-llama",
    "mistralai",
    "google",
    "microsoft",
    "deepseek-ai",
    "openai",
    "anthropic",
    "nvidia",
    "ibm-granite",
    "allenai",
    "tiiuae",
    "cohereforai",
    "internlm",
    "thudm",
    "01-ai",
    "perplexity-ai",
    "nousresearch",
    "xai-org",
];

#[derive(Debug, Clone, Default)]
pub struct ModelMeta {
    pub id: String,
    pub author: String,
    pub created_at: Option<i64>,
    pub last_modified: Option<i64>,
    pub created_raw: String,
    pub modified_raw: String,
    pub downloads: u64,
    pub likes: u64,
    pub gated: bool,
    pub files: Vec<String>,
    pub base_models: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UserMeta {
    pub name: String,
    pub created_at: Option<i64>,
    pub num_models: u64,
    pub num_followers: u64,
    pub is_pro: bool,
}

pub struct HfClient {
    agent: ureq::Agent,
    token: Option<String>,
}

impl HfClient {
    pub fn new() -> Self {
        let agent = ureq::AgentBuilder::new()
            .user_agent(&format!("weightsentinel/{}", crate::VERSION))
            .timeout_read(std::time::Duration::from_secs(30))
            .timeout_write(std::time::Duration::from_secs(30))
            .build();
        HfClient {
            agent,
            token: std::env::var("HF_TOKEN").ok().filter(|t| !t.is_empty()),
        }
    }

    fn get(&self, url: &str) -> ureq::Request {
        let req = self.agent.get(url);
        match &self.token {
            Some(t) => req.set("Authorization", &format!("Bearer {t}")),
            None => req,
        }
    }

    pub fn json(&self, url: &str) -> Result<Value, String> {
        let resp = self.get(url).call().map_err(fmt_err)?;
        let mut s = String::new();
        resp.into_reader()
            .take(MAX_SMALL_FILE)
            .read_to_string(&mut s)
            .map_err(|e| e.to_string())?;
        serde_json::from_str(&s).map_err(|e| e.to_string())
    }

    pub fn text(&self, url: &str) -> Result<Option<String>, String> {
        match self.get(url).call() {
            Ok(resp) => {
                let mut buf = Vec::new();
                resp.into_reader()
                    .take(MAX_SMALL_FILE)
                    .read_to_end(&mut buf)
                    .map_err(|e| e.to_string())?;
                Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
            }
            Err(ureq::Error::Status(404, _)) => Ok(None),
            Err(e) => Err(fmt_err(e)),
        }
    }

    /// Fetch `len` bytes at `start`. Returns (bytes, total file size).
    pub fn range(&self, url: &str, start: u64, len: u64) -> Result<Option<(Vec<u8>, u64)>, String> {
        let end = start.saturating_add(len).saturating_sub(1);
        let req = self.get(url).set("Range", &format!("bytes={start}-{end}"));
        match req.call() {
            Ok(resp) => {
                let total = resp
                    .header("Content-Range")
                    .and_then(|cr| cr.rsplit('/').next())
                    .and_then(|t| t.trim().parse::<u64>().ok())
                    .unwrap_or(0);
                let mut buf = Vec::new();
                resp.into_reader()
                    .take(len)
                    .read_to_end(&mut buf)
                    .map_err(|e| e.to_string())?;
                let total = if total == 0 { buf.len() as u64 } else { total };
                Ok(Some((buf, total)))
            }
            Err(ureq::Error::Status(404, _)) | Err(ureq::Error::Status(416, _)) => Ok(None),
            Err(e) => Err(fmt_err(e)),
        }
    }
}

impl Default for HfClient {
    fn default() -> Self {
        Self::new()
    }
}

fn fmt_err(e: ureq::Error) -> String {
    match e {
        ureq::Error::Status(code, resp) => format!("HTTP {code} {}", resp.status_text()),
        ureq::Error::Transport(t) => format!("transport error: {t}"),
    }
}

fn collect_base_models(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => {
            if !s.is_empty() && !out.contains(s) {
                out.push(s.clone());
            }
        }
        Value::Array(a) => {
            for x in a {
                collect_base_models(x, out);
            }
        }
        Value::Object(o) => {
            for k in ["repo", "id", "modelId"] {
                if let Some(s) = o.get(k).and_then(|x| x.as_str()) {
                    if !out.contains(&s.to_string()) {
                        out.push(s.to_string());
                    }
                    return;
                }
            }
        }
        _ => {}
    }
}

pub fn parse_model_meta(v: &Value) -> ModelMeta {
    let id = v
        .get("id")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let author = v
        .get("author")
        .and_then(|x| x.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| id.split('/').next().unwrap_or("").to_string());
    let files = v
        .get("siblings")
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|s| {
                    s.get("rfilename")
                        .and_then(|r| r.as_str())
                        .map(|s| s.to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    let mut base_models = Vec::new();
    if let Some(cd) = v.get("cardData")
        && let Some(bm) = cd.get("base_model")
    {
        collect_base_models(bm, &mut base_models);
    }
    ModelMeta {
        id,
        author,
        created_at: v
            .get("createdAt")
            .and_then(|x| x.as_str())
            .and_then(days_from_iso),
        last_modified: v
            .get("lastModified")
            .and_then(|x| x.as_str())
            .and_then(days_from_iso),
        created_raw: v
            .get("createdAt")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        modified_raw: v
            .get("lastModified")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        downloads: v.get("downloads").and_then(|x| x.as_u64()).unwrap_or(0),
        likes: v.get("likes").and_then(|x| x.as_u64()).unwrap_or(0),
        gated: v
            .get("gated")
            .map(|g| {
                g.as_bool()
                    .unwrap_or_else(|| g.as_str().map(|s| s != "false").unwrap_or(false))
            })
            .unwrap_or(false),
        files,
        base_models,
    }
}

pub fn parse_user_meta(v: &Value) -> UserMeta {
    UserMeta {
        name: v
            .get("user")
            .or_else(|| v.get("name"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        created_at: v
            .get("createdAt")
            .and_then(|x| x.as_str())
            .and_then(days_from_iso),
        num_models: v.get("numModels").and_then(|x| x.as_u64()).unwrap_or(0),
        num_followers: v.get("numFollowers").and_then(|x| x.as_u64()).unwrap_or(0),
        is_pro: v.get("isPro").and_then(|x| x.as_bool()).unwrap_or(false),
    }
}

pub fn now_days() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| (d.as_secs() / 86_400) as i64)
        .unwrap_or(0)
}

pub fn days_from_iso(s: &str) -> Option<i64> {
    let y: i64 = s.get(0..4)?.parse().ok()?;
    let m: i64 = s.get(5..7)?.parse().ok()?;
    let d: i64 = s.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn sig(
    signals: &mut Vec<Signal>,
    score: &mut i32,
    weight: i32,
    label: &str,
    value: impl Into<String>,
) {
    *score += weight;
    signals.push(Signal {
        label: label.to_string(),
        value: value.into(),
        weight,
    });
}

fn has_pickle_ext(f: &str) -> bool {
    let l = f.to_ascii_lowercase();
    [
        ".bin", ".pt", ".pth", ".ckpt", ".pkl", ".pickle", ".joblib", ".dill",
    ]
    .iter()
    .any(|e| l.ends_with(e))
}

/// Heuristic trust score (0..100), documented in README. Starts at 50.
pub fn rate(meta: &ModelMeta, user: Option<&UserMeta>, now_days: i64) -> Reputation {
    let mut signals = Vec::new();
    let mut score: i32 = 50;
    let author_l = meta.author.to_ascii_lowercase();

    if KNOWN_PUBLISHERS.contains(&author_l.as_str()) {
        sig(
            &mut signals,
            &mut score,
            15,
            "Known publisher",
            &meta.author,
        );
    } else {
        sig(
            &mut signals,
            &mut score,
            0,
            "Publisher",
            "not in the known-publisher list",
        );
    }

    match user {
        Some(u) => {
            if let Some(c) = u.created_at {
                let age = now_days - c;
                if age >= 365 {
                    sig(
                        &mut signals,
                        &mut score,
                        10,
                        "Account age",
                        format!("{age} days"),
                    );
                } else if age >= 90 {
                    sig(
                        &mut signals,
                        &mut score,
                        5,
                        "Account age",
                        format!("{age} days"),
                    );
                } else if age < 30 {
                    sig(
                        &mut signals,
                        &mut score,
                        -20,
                        "Account age",
                        format!("{age} days (new account)"),
                    );
                } else {
                    sig(
                        &mut signals,
                        &mut score,
                        0,
                        "Account age",
                        format!("{age} days"),
                    );
                }
            }
            if u.num_followers >= 1000 {
                sig(
                    &mut signals,
                    &mut score,
                    8,
                    "Followers",
                    u.num_followers.to_string(),
                );
            } else if u.num_followers >= 100 {
                sig(
                    &mut signals,
                    &mut score,
                    4,
                    "Followers",
                    u.num_followers.to_string(),
                );
            } else if u.num_followers < 5 {
                sig(
                    &mut signals,
                    &mut score,
                    -5,
                    "Followers",
                    u.num_followers.to_string(),
                );
            }
            if u.num_models >= 20 {
                sig(
                    &mut signals,
                    &mut score,
                    4,
                    "Published models",
                    u.num_models.to_string(),
                );
            }
            if u.is_pro {
                sig(&mut signals, &mut score, 2, "Pro account", "yes");
            }
        }
        None => sig(
            &mut signals,
            &mut score,
            -5,
            "Author profile",
            "not found or private",
        ),
    }

    if let (Some(c), Some(m)) = (meta.created_at, meta.last_modified) {
        let age = now_days - c;
        if age >= 180 {
            sig(
                &mut signals,
                &mut score,
                5,
                "Repo age",
                format!("{age} days"),
            );
        } else if age < 7 {
            sig(
                &mut signals,
                &mut score,
                -10,
                "Repo age",
                format!("{age} days (very new)"),
            );
        }
        if m - c > 60 {
            sig(
                &mut signals,
                &mut score,
                -3,
                "Modified after creation",
                format!("{} days later", m - c),
            );
        }
    }

    if meta.downloads >= 10_000 {
        sig(
            &mut signals,
            &mut score,
            8,
            "Downloads",
            meta.downloads.to_string(),
        );
    } else if meta.downloads >= 1_000 {
        sig(
            &mut signals,
            &mut score,
            4,
            "Downloads",
            meta.downloads.to_string(),
        );
    } else if meta.downloads < 10 {
        sig(
            &mut signals,
            &mut score,
            -5,
            "Downloads",
            meta.downloads.to_string(),
        );
    }
    if meta.likes >= 100 {
        sig(&mut signals, &mut score, 4, "Likes", meta.likes.to_string());
    } else if meta.likes >= 10 {
        sig(&mut signals, &mut score, 2, "Likes", meta.likes.to_string());
    }

    if !meta.base_models.is_empty() {
        sig(
            &mut signals,
            &mut score,
            4,
            "Base model lineage",
            meta.base_models.join(", "),
        );
    } else {
        sig(
            &mut signals,
            &mut score,
            -3,
            "Base model lineage",
            "not declared",
        );
    }
    if meta.gated {
        sig(
            &mut signals,
            &mut score,
            2,
            "Gated repo",
            "requires accepting terms",
        );
    }

    if meta
        .files
        .iter()
        .any(|f| f.eq_ignore_ascii_case("readme.md"))
    {
        sig(
            &mut signals,
            &mut score,
            4,
            "Model card",
            "README.md present",
        );
    } else {
        sig(
            &mut signals,
            &mut score,
            -10,
            "Model card",
            "README.md missing",
        );
    }

    let pickle: Vec<&String> = meta.files.iter().filter(|f| has_pickle_ext(f)).collect();
    if !pickle.is_empty() {
        sig(
            &mut signals,
            &mut score,
            -15,
            "Pickle-serialised files",
            format!("{} file(s), e.g. {}", pickle.len(), pickle[0]),
        );
    }

    if meta
        .files
        .iter()
        .any(|f| f.to_ascii_lowercase().ends_with(".py"))
    {
        sig(
            &mut signals,
            &mut score,
            -5,
            "Python modules in repo",
            "only run with trust_remote_code",
        );
    }

    let score = score.clamp(0, 100) as u8;
    let grade = match score {
        85..=100 => "A",
        70..=84 => "B",
        55..=69 => "C",
        40..=54 => "D",
        _ => "F",
    }
    .to_string();
    Reputation {
        score,
        grade,
        signals,
    }
}

fn is_config_file(f: &str) -> bool {
    let l = f.to_ascii_lowercase();
    let base = l.rsplit('/').next().unwrap_or(&l);
    base == "config.json"
        || base.starts_with("tokenizer_config")
        || base.contains("chat_template")
        || base.ends_with(".jinja")
        || base.ends_with(".j2")
}

pub struct RepoOptions {
    pub max_files: usize,
    pub no_remote: bool,
}

impl Default for RepoOptions {
    fn default() -> Self {
        RepoOptions {
            max_files: 8,
            no_remote: false,
        }
    }
}

/// Accept `org/name`, `https://huggingface.co/org/name`, `hf.co/org/name`,
/// `org/name/tree/main`, or `org/name.git` and return `org/name`.
pub fn normalize_repo(input: &str) -> String {
    let mut s = input.trim();
    for prefix in [
        "https://",
        "http://",
        "www.",
        "huggingface.co/",
        "hf.co/",
        "models/",
    ] {
        s = s.strip_prefix(prefix).unwrap_or(s);
    }
    s = s.trim_end_matches('/');
    let mut parts = s.split('/').filter(|p| !p.is_empty());
    let owner = parts.next().unwrap_or("");
    let name = parts.next().unwrap_or("");
    let joined = if name.is_empty() {
        owner.to_string()
    } else {
        format!("{owner}/{name}")
    };
    joined.strip_suffix(".git").unwrap_or(&joined).to_string()
}

pub fn scan_repo(repo: &str, opts: &RepoOptions) -> Report {
    let repo = normalize_repo(repo);
    let repo = repo.as_str();
    let client = HfClient::new();
    let mut rep = Report::new(format!("hf:{repo}"));

    let meta_json = match client.json(&format!("https://huggingface.co/api/models/{repo}")) {
        Ok(v) => v,
        Err(e) => {
            rep.notes.push(format!("Hugging Face API error: {e}"));
            rep.verdict = Verdict::Error;
            return rep;
        }
    };
    let meta = parse_model_meta(&meta_json);
    if meta.id.is_empty() {
        rep.notes
            .push("repository not found or empty metadata".to_string());
        rep.verdict = Verdict::Error;
        return rep;
    }

    let user = client
        .json(&format!(
            "https://huggingface.co/api/users/{}/overview",
            meta.author
        ))
        .or_else(|_| {
            client.json(&format!(
                "https://huggingface.co/api/organizations/{}/overview",
                meta.author
            ))
        })
        .ok()
        .map(|v| parse_user_meta(&v));

    rep.notes.push(format!(
        "author={} created={} modified={} downloads={} likes={} gated={}",
        meta.author, meta.created_raw, meta.modified_raw, meta.downloads, meta.likes, meta.gated
    ));
    if !meta.base_models.is_empty() {
        rep.notes
            .push(format!("base_model: {}", meta.base_models.join(", ")));
    }
    rep.notes
        .push(format!("{} file(s) in repository", meta.files.len()));
    rep.reputation = Some(rate(&meta, user.as_ref(), now_days()));

    // Small text artifacts: config, tokenizer config, chat templates.
    let mut scanned = 0usize;
    for f in meta.files.iter().filter(|f| is_config_file(f)) {
        let url = format!("https://huggingface.co/{repo}/raw/main/{f}");
        match client.text(&url) {
            Ok(Some(text)) => {
                let path = format!("hf:{repo}/{f}");
                let l = f.to_ascii_lowercase();
                let fr = if l.ends_with(".json") {
                    config::scan_json_file(&text, &path)
                } else {
                    config::scan_template_file(&text, &path)
                };
                let mut fr = fr;
                fr.remote = true;
                rep.push(fr);
                scanned += 1;
            }
            Ok(None) => {}
            Err(e) => rep.notes.push(format!("could not fetch {f}: {e}")),
        }
    }

    // Pickle-serialised weights present: risky format, must be downloaded to scan.
    let pickle_files: Vec<&String> = meta.files.iter().filter(|f| has_pickle_ext(f)).collect();
    if !pickle_files.is_empty() {
        let mut fr = FileReport::new(format!("hf:{repo}"), "pickle", None);
        fr.remote = true;
        fr.add(Finding::new(
            "HF-004",
            Severity::Medium,
            Impact::Incomplete,
            format!(
                "{} pickle-serialised weight file(s) present (e.g. {}): they run code when loaded, download and scan them with `weightsentinel scan`",
                pickle_files.len(),
                pickle_files[0]
            ),
        ));
        rep.push(fr);
        scanned += 1;
    }

    // Model files: header-only scan via Range requests.
    let model_files: Vec<&String> = meta
        .files
        .iter()
        .filter(|f| {
            let l = f.to_ascii_lowercase();
            l.ends_with(".gguf") || l.ends_with(".safetensors")
        })
        .collect();
    if opts.no_remote {
        rep.notes.push(format!(
            "{} model file(s) not scanned (--no-remote)",
            model_files.len()
        ));
    } else {
        let mut done = 0usize;
        for f in &model_files {
            if done >= opts.max_files {
                rep.notes.push(format!(
                    "file limit ({}) reached: {} model file(s) left unscanned",
                    opts.max_files,
                    model_files.len() - done
                ));
                break;
            }
            match remote_scan_file(&client, repo, f) {
                Some(fr) => {
                    rep.push(fr);
                    done += 1;
                    scanned += 1;
                }
                None => rep.notes.push(format!("{f}: not found via resolve URL")),
            }
        }
    }

    rep.notes
        .push(format!("{scanned} artifact(s) inspected on {}", meta.id));
    rep.finalize();
    rep
}

fn remote_scan_file(client: &HfClient, repo: &str, file: &str) -> Option<FileReport> {
    let url = format!("https://huggingface.co/{repo}/resolve/main/{file}");
    let path = format!("hf:{repo}/{file}");
    let mut want: u64 = PREFIX_BYTES;
    loop {
        let (prefix, total) = match client.range(&url, 0, want) {
            Ok(Some(x)) => x,
            Ok(None) => return None,
            Err(e) => {
                let mut r = FileReport::new(path, "unknown", None);
                r.remote = true;
                r.add(Finding::new(
                    "HF-000",
                    Severity::Medium,
                    Impact::Incomplete,
                    format!("range request failed: {e}"),
                ));
                return Some(r);
            }
        };
        let available = prefix.len() as u64;
        let mut cur = Cursor::new(prefix.clone());
        let mut r = if prefix.starts_with(b"GGUF") {
            gguf::scan(&mut cur, available, total, &path)
        } else {
            safetensors::scan(&mut cur, available, total, &path)
        };
        r.remote = true;
        let needs_more = available < total
            && r.findings.iter().any(|f| {
                f.impact == Impact::Incomplete && matches!(f.rule.as_str(), "GGUF-000" | "ST-005")
            });
        if needs_more && want < MAX_PREFIX_BYTES {
            want = want.saturating_mul(4).min(MAX_PREFIX_BYTES);
            continue;
        }
        return Some(r);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn meta() -> ModelMeta {
        parse_model_meta(&json!({
            "id": "someone/Cool-Model-GGUF",
            "author": "someone",
            "createdAt": "2026-01-01T00:00:00.000Z",
            "lastModified": "2026-01-02T00:00:00.000Z",
            "downloads": 5,
            "likes": 0,
            "gated": false,
            "cardData": {"base_model": ["org/Base-Model"]},
            "siblings": [{"rfilename": "model-Q4.gguf"}, {"rfilename": "README.md"}]
        }))
    }

    #[test]
    fn normalizes_repo_inputs() {
        assert_eq!(normalize_repo("org/model"), "org/model");
        assert_eq!(
            normalize_repo("https://huggingface.co/org/model/"),
            "org/model"
        );
        assert_eq!(normalize_repo("hf.co/org/model/tree/main"), "org/model");
        assert_eq!(normalize_repo("models/org/model.git"), "org/model");
        assert_eq!(normalize_repo("  org/model  "), "org/model");
    }

    #[test]
    fn iso_dates_convert() {
        assert_eq!(days_from_iso("1970-01-01T00:00:00Z"), Some(0));
        assert!(days_from_iso("2026-12-25") > Some(20_000));
    }

    #[test]
    fn parses_meta_and_base_model() {
        let m = meta();
        assert_eq!(m.author, "someone");
        assert_eq!(m.base_models, vec!["org/Base-Model".to_string()]);
        assert_eq!(m.files.len(), 2);
    }

    #[test]
    fn known_publisher_scores_higher() {
        let now = days_from_iso("2026-12-25").unwrap();
        let m = meta();
        let low = rate(&m, None, now);
        let mut m2 = m.clone();
        m2.author = "mradermacher".to_string();
        let mut m2s = m2.clone();
        m2s.author = "mradermacher".to_string();
        let high = rate(&m2s, None, now);
        assert!(high.score > low.score, "{} vs {}", high.score, low.score);
    }

    #[test]
    fn new_account_and_pickle_files_lower_score() {
        let now = days_from_iso("2026-12-25").unwrap();
        let m = meta();
        let base = rate(&m, None, now).score;
        let user = UserMeta {
            name: "someone".into(),
            created_at: Some(now - 3),
            num_models: 1,
            num_followers: 1,
            is_pro: false,
        };
        let mut m2 = m.clone();
        m2.files.push("pytorch_model.bin".to_string());
        let low = rate(&m2, Some(&user), now).score;
        assert!(low < base, "{low} vs {base}");
    }
}
