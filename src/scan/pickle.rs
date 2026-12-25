//! Static pickle opcode scanner (never executes anything) and ZIP / PyTorch
//! checkpoint container analysis.

use std::collections::{HashMap, HashSet};
use std::io::Read;

use crate::rules;
use crate::verdict::{FileReport, Finding, Impact, Severity};

pub const MAX_PICKLE_BYTES: u64 = 512 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalRef {
    pub module: String,
    pub name: String,
    pub called: bool,
}

#[derive(Debug, Default)]
pub struct PickleScan {
    pub globals: Vec<GlobalRef>,
    pub error: Option<String>,
    pub opcodes: usize,
    pub protocol: Option<u8>,
    pub stopped: bool,
}

#[derive(Debug, Clone)]
enum Val {
    Str(String),
    Global(String, String),
    Marker,
    Other,
}

#[derive(Default)]
struct St {
    stack: Vec<Val>,
    memo: HashMap<u64, Val>,
    globals: Vec<GlobalRef>,
    protocol: Option<u8>,
    opcodes: usize,
    stopped: bool,
}

struct Rd<'a> {
    data: &'a [u8],
    i: usize,
}

impl<'a> Rd<'a> {
    fn u8(&mut self) -> Result<u8, String> {
        let b = *self
            .data
            .get(self.i)
            .ok_or_else(|| "truncated opcode argument".to_string())?;
        self.i += 1;
        Ok(b)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .i
            .checked_add(n)
            .ok_or_else(|| "length overflow".to_string())?;
        if end > self.data.len() {
            return Err(format!(
                "truncated opcode argument ({n} bytes wanted at offset {})",
                self.i
            ));
        }
        let s = &self.data[self.i..end];
        self.i = end;
        Ok(s)
    }
    fn u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Result<u64, String> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
    fn line(&mut self) -> Result<String, String> {
        let start = self.i;
        while self.i < self.data.len() && self.data[self.i] != b'\n' {
            self.i += 1;
        }
        if self.i >= self.data.len() {
            return Err("unterminated text line".to_string());
        }
        let s = String::from_utf8_lossy(&self.data[start..self.i]).into_owned();
        self.i += 1;
        Ok(s)
    }
    fn string(&mut self, n: usize) -> Result<String, String> {
        let b = self.take(n)?;
        Ok(String::from_utf8_lossy(b).into_owned())
    }
}

fn pop(st: &mut St) -> Val {
    st.stack.pop().unwrap_or(Val::Other)
}

fn pop_to_mark(st: &mut St) -> Vec<Val> {
    let mut items = Vec::new();
    while let Some(v) = st.stack.pop() {
        if matches!(v, Val::Marker) {
            break;
        }
        items.push(v);
    }
    items.reverse();
    items
}

fn record_import(globals: &mut Vec<GlobalRef>, v: &Val) {
    if let Val::Global(m, n) = v {
        globals.push(GlobalRef {
            module: m.clone(),
            name: n.clone(),
            called: false,
        });
    }
}

fn record_call(globals: &mut Vec<GlobalRef>, v: &Val) {
    if let Val::Global(m, n) = v {
        globals.push(GlobalRef {
            module: m.clone(),
            name: n.clone(),
            called: true,
        });
    }
}

fn memo_key(k: u64, st: &mut St) {
    let top = st.stack.last().cloned().unwrap_or(Val::Other);
    st.memo.insert(k, top);
}

fn memo_get(k: u64, st: &mut St) {
    let v = st.memo.get(&k).cloned().unwrap_or(Val::Other);
    st.stack.push(v);
}

fn run(rd: &mut Rd, st: &mut St) -> Result<(), String> {
    loop {
        if rd.i >= rd.data.len() {
            return Ok(());
        }
        let op = rd.u8()?;
        st.opcodes += 1;
        if st.opcodes > 20_000_000 {
            return Err("opcode limit exceeded".to_string());
        }
        match op {
            0x2e => {
                st.stopped = true;
                return Ok(());
            }
            0x80 => st.protocol = Some(rd.u8()?),
            0x95 => {
                rd.u64()?;
            }
            0x28 => st.stack.push(Val::Marker),
            0x30 => {
                st.stack.pop();
            }
            0x31 => {
                pop_to_mark(st);
            }
            0x32 => {
                if let Some(v) = st.stack.last().cloned() {
                    st.stack.push(v);
                }
            }
            0x46 | 0x49 | 0x4c => {
                rd.line()?;
                st.stack.push(Val::Other);
            }
            0x4a => {
                rd.take(4)?;
                st.stack.push(Val::Other);
            }
            0x4b => {
                rd.take(1)?;
                st.stack.push(Val::Other);
            }
            0x4d => {
                rd.take(2)?;
                st.stack.push(Val::Other);
            }
            0x4e => st.stack.push(Val::Other),
            0x50 => {
                rd.line()?;
                st.stack.push(Val::Other);
            }
            0x51 => {
                st.stack.pop();
            }
            0x52 => {
                let _args = pop(st);
                let func = pop(st);
                record_call(&mut st.globals, &func);
                st.stack.push(Val::Other);
            }
            0x53 | 0x56 => {
                rd.line()?;
                st.stack.push(Val::Str(String::new()));
            }
            0x54 => {
                let n = rd.u32()? as usize;
                rd.take(n)?;
                st.stack.push(Val::Str(String::new()));
            }
            0x55 => {
                let n = rd.u8()? as usize;
                rd.take(n)?;
                st.stack.push(Val::Str(String::new()));
            }
            0x58 => {
                let n = rd.u32()? as usize;
                let s = rd.string(n)?;
                st.stack.push(Val::Str(s));
            }
            0x42 => {
                let n = rd.u32()? as usize;
                rd.take(n)?;
                st.stack.push(Val::Other);
            }
            0x43 => {
                let n = rd.u8()? as usize;
                rd.take(n)?;
                st.stack.push(Val::Other);
            }
            0x8c => {
                let n = rd.u8()? as usize;
                let s = rd.string(n)?;
                st.stack.push(Val::Str(s));
            }
            0x8d => {
                let n = rd.u64()?;
                if n > (1 << 30) {
                    return Err("string too long".to_string());
                }
                let s = rd.string(n as usize)?;
                st.stack.push(Val::Str(s));
            }
            0x8e | 0x96 => {
                let n = rd.u64()?;
                if n > (1 << 30) {
                    return Err("bytes too long".to_string());
                }
                rd.take(n as usize)?;
                st.stack.push(Val::Other);
            }
            0x61 | 0x73 => {
                st.stack.pop();
                st.stack.pop();
            }
            0x62 => {
                st.stack.pop();
            }
            0x63 => {
                let m = rd.line()?;
                let n = rd.line()?;
                let g = Val::Global(m, n);
                record_import(&mut st.globals, &g);
                st.stack.push(g);
            }
            0x64 => {
                pop_to_mark(st);
                st.stack.push(Val::Other);
            }
            0x65 => {
                pop_to_mark(st);
            }
            0x67 => {
                let k = rd.line()?.parse::<u64>().unwrap_or(0);
                memo_get(k, st);
            }
            0x68 => {
                let k = rd.u8()? as u64;
                memo_get(k, st);
            }
            0x6a => {
                let k = rd.u32()? as u64;
                memo_get(k, st);
            }
            0x69 => {
                let m = rd.line()?;
                let n = rd.line()?;
                st.globals.push(GlobalRef {
                    module: m,
                    name: n,
                    called: true,
                });
                pop_to_mark(st);
                st.stack.push(Val::Other);
            }
            0x6c => {
                pop_to_mark(st);
                st.stack.push(Val::Other);
            }
            0x6f => {
                let items = pop_to_mark(st);
                if let Some(first) = items.first() {
                    record_call(&mut st.globals, first);
                }
                st.stack.push(Val::Other);
            }
            0x70 => {
                let k = rd.line()?.parse::<u64>().unwrap_or(0);
                memo_key(k, st);
            }
            0x71 => {
                let k = rd.u8()? as u64;
                memo_key(k, st);
            }
            0x72 => {
                let k = rd.u32()? as u64;
                memo_key(k, st);
            }
            0x74 => {
                pop_to_mark(st);
                st.stack.push(Val::Other);
            }
            0x75 => {
                pop_to_mark(st);
            }
            0x7d | 0x5d | 0x29 | 0x88 | 0x89 => st.stack.push(Val::Other),
            0x81 => {
                st.stack.pop();
                let cls = pop(st);
                record_call(&mut st.globals, &cls);
                st.stack.push(Val::Other);
            }
            0x92 => {
                st.stack.pop();
                st.stack.pop();
                let cls = pop(st);
                record_call(&mut st.globals, &cls);
                st.stack.push(Val::Other);
            }
            0x82 => {
                rd.take(1)?;
                st.stack.push(Val::Global(
                    "copyreg".to_string(),
                    "<extension>".to_string(),
                ));
            }
            0x83 => {
                rd.take(2)?;
                st.stack.push(Val::Global(
                    "copyreg".to_string(),
                    "<extension>".to_string(),
                ));
            }
            0x84 => {
                rd.take(4)?;
                st.stack.push(Val::Global(
                    "copyreg".to_string(),
                    "<extension>".to_string(),
                ));
            }
            0x85 => {
                st.stack.pop();
                st.stack.push(Val::Other);
            }
            0x86 => {
                st.stack.pop();
                st.stack.pop();
                st.stack.push(Val::Other);
            }
            0x87 => {
                st.stack.pop();
                st.stack.pop();
                st.stack.pop();
                st.stack.push(Val::Other);
            }
            0x8a => {
                let n = rd.u8()? as usize;
                rd.take(n)?;
                st.stack.push(Val::Other);
            }
            0x8b => {
                let n = rd.u32()? as usize;
                rd.take(n)?;
                st.stack.push(Val::Other);
            }
            0x8f => st.stack.push(Val::Other),
            0x90 => {
                pop_to_mark(st);
            }
            0x91 => {
                pop_to_mark(st);
                st.stack.push(Val::Other);
            }
            0x93 => {
                let name = pop(st);
                let module = pop(st);
                let g = match (module, name) {
                    (Val::Str(m), Val::Str(n)) => {
                        let g = Val::Global(m, n);
                        record_import(&mut st.globals, &g);
                        g
                    }
                    _ => Val::Other,
                };
                st.stack.push(g);
            }
            0x94 => {
                let k = st.memo.len() as u64;
                memo_key(k, st);
            }
            0x97 => st.stack.push(Val::Other),
            0x98 => {}
            _ => {
                return Err(format!(
                    "unknown pickle opcode 0x{op:02x} at offset {}",
                    rd.i.saturating_sub(1)
                ));
            }
        }
    }
}

/// Disassemble a pickle opcode stream without running any code.
pub fn scan_pickle(data: &[u8]) -> PickleScan {
    let mut st = St::default();
    let mut rd = Rd { data, i: 0 };
    let run_err = run(&mut rd, &mut st).err();
    let error = run_err.or_else(|| {
        if !st.stopped && data.len() > 1 {
            Some("pickle stream ended without STOP opcode".to_string())
        } else {
            None
        }
    });

    let mut merged: Vec<GlobalRef> = Vec::new();
    for g in st.globals {
        if let Some(e) = merged
            .iter_mut()
            .find(|x| x.module == g.module && x.name == g.name)
        {
            e.called |= g.called;
        } else {
            merged.push(g);
        }
    }

    PickleScan {
        globals: merged,
        error,
        opcodes: st.opcodes,
        protocol: st.protocol,
        stopped: st.stopped,
    }
}

pub fn pickle_findings(scan: &PickleScan, label: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for g in &scan.globals {
        let Some(risk) = rules::classify_callable(&g.module, &g.name) else {
            continue;
        };
        let qualified = format!("{}.{}", g.module, g.name);
        if g.called {
            findings.push(
                Finding::new(
                    "PKL-001",
                    risk.severity,
                    risk.impact,
                    format!("`{qualified}` is invoked at load time: {}", risk.reason),
                )
                .location(format!("{label}:{qualified}")),
            );
        } else {
            findings.push(
                Finding::new(
                    "PKL-002",
                    risk.severity,
                    Impact::Suspicious,
                    format!(
                        "`{qualified}` is referenced but not invoked: {}",
                        risk.reason
                    ),
                )
                .location(format!("{label}:{qualified}")),
            );
        }
        if findings.len() >= 24 {
            break;
        }
    }
    findings
}

/// Scan a raw pickle byte stream and build its report.
pub fn scan_pickle_report(data: &[u8], path: &str) -> FileReport {
    let mut rep = FileReport::new(path, "pickle", Some(data.len() as u64));
    let ps = scan_pickle(data);
    for f in pickle_findings(&ps, path) {
        rep.add(f);
    }
    let proto = match ps.protocol {
        Some(p) => format!("pickle protocol {p}"),
        None => "pickle protocol 0/legacy".to_string(),
    };
    rep.detail(format!(
        "{proto}, {} opcode(s), {} global reference(s)",
        ps.opcodes,
        ps.globals.len()
    ));
    if let Some(e) = &ps.error {
        rep.add(Finding::new(
            "PKL-003",
            Severity::Medium,
            Impact::Incomplete,
            format!("pickle stream could not be fully parsed: {e}"),
        ));
    }
    rep
}

/// Scan a ZIP container (PyTorch checkpoints, .pt/.bin, or any archive).
pub fn scan_zip<R: Read + std::io::Seek>(reader: R, file_size: u64, path: &str) -> FileReport {
    let mut rep = FileReport::new(path, "zip", Some(file_size));
    let mut zip = match zip::ZipArchive::new(reader) {
        Ok(z) => z,
        Err(e) => {
            rep.add(Finding::new(
                "ZIP-000",
                Severity::High,
                Impact::Incomplete,
                format!("ZIP archive could not be opened: {e}"),
            ));
            return rep;
        }
    };
    let count = zip.len();
    if count > 100_000 {
        rep.add(Finding::new(
            "ZIP-003",
            Severity::High,
            Impact::Suspicious,
            format!("ZIP archive declares {count} entries"),
        ));
        return rep;
    }

    let mut names: HashSet<String> = HashSet::new();
    let mut total_uncompressed: u64 = 0;
    let mut total_compressed: u64 = 0;
    let mut pkl_entries: Vec<(usize, String)> = Vec::new();

    for i in 0..count {
        let file = match zip.by_index(i) {
            Ok(f) => f,
            Err(e) => {
                rep.add(Finding::new(
                    "ZIP-000",
                    Severity::Medium,
                    Impact::Incomplete,
                    format!("ZIP entry #{i} could not be read: {e}"),
                ));
                continue;
            }
        };
        let name = match file.name() {
            Ok(n) => n.to_string(),
            Err(_) => format!("<invalid name #{i}>"),
        };
        if name.starts_with('/')
            || name.starts_with('\\')
            || name.contains(":\\")
            || name.split(['/', '\\']).any(|c| c == "..")
        {
            rep.add(
                Finding::new(
                    "ZIP-001",
                    Severity::High,
                    Impact::Suspicious,
                    format!("path traversal entry `{name}`"),
                )
                .location(format!("{path}!{name}")),
            );
        }
        if !names.insert(name.clone()) {
            rep.add(Finding::new(
                "ZIP-002",
                Severity::Medium,
                Impact::Suspicious,
                format!("duplicate archive entry `{name}` (overlay / polyglot)"),
            ));
        }
        if let Some(mode) = file.unix_mode()
            && mode & 0o170000 == 0o120000
        {
            rep.add(Finding::new(
                "ZIP-004",
                Severity::High,
                Impact::Suspicious,
                format!("symlink entry `{name}`"),
            ));
        }
        let size = file.size();
        let csize = file.compressed_size();
        total_uncompressed = total_uncompressed.saturating_add(size);
        total_compressed = total_compressed.saturating_add(csize);
        // Real checkpoints often contain large zero regions that compress well;
        // only extreme ratios on large entries are treated as a bomb indicator.
        if size > (10 << 20) && csize > 0 {
            let ratio = size / csize.max(1);
            if size > (100 << 20) && ratio > 1000 {
                rep.add(Finding::new(
                    "ZIP-003",
                    Severity::High,
                    Impact::Suspicious,
                    format!("zip-bomb ratio on `{name}`: {size} bytes from {csize}"),
                ));
            } else if ratio > 100 {
                rep.add(Finding::new(
                    "ZIP-003",
                    Severity::Low,
                    Impact::Info,
                    format!("high compression ratio on `{name}`: {size} bytes from {csize}"),
                ));
            }
        }
        if name.ends_with(".pkl") || name.ends_with(".pickle") || name == "data.pkl" {
            pkl_entries.push((i, name));
        }
    }

    if total_compressed > 0
        && total_uncompressed / total_compressed > 1000
        && total_uncompressed > (1 << 30)
    {
        rep.add(Finding::new(
            "ZIP-003",
            Severity::High,
            Impact::Suspicious,
            format!(
                "archive-level zip bomb ratio: {total_uncompressed} bytes declared from {total_compressed}"
            ),
        ));
    }

    let mut scanned = 0usize;
    for (idx, name) in pkl_entries.iter().take(64) {
        let Ok(mut file) = zip.by_index(*idx) else {
            continue;
        };
        let mut buf = Vec::new();
        if let Err(e) = file.by_ref().take(MAX_PICKLE_BYTES).read_to_end(&mut buf) {
            rep.add(Finding::new(
                "ZIP-005",
                Severity::Medium,
                Impact::Incomplete,
                format!("could not read pickle entry `{name}`: {e}"),
            ));
            continue;
        }
        let sub_label = format!("{path}!{name}");
        let ps = scan_pickle(&buf);
        for f in pickle_findings(&ps, &sub_label) {
            rep.add(f);
        }
        if let Some(e) = &ps.error {
            rep.add(
                Finding::new(
                    "PKL-003",
                    Severity::Medium,
                    Impact::Incomplete,
                    format!("pickle `{name}` not fully parsed: {e}"),
                )
                .location(sub_label.clone()),
            );
        }
        scanned += 1;
    }

    rep.detail(format!(
        "ZIP: {count} entries, {scanned} pickle stream(s) scanned, {total_uncompressed} bytes uncompressed declared"
    ));
    rep
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verdict::Verdict;

    #[test]
    fn detects_proto2_os_system() {
        // PROTO 2, GLOBAL posix.system, BINUNICODE "hello", TUPLE1, REDUCE, STOP
        let mut p: Vec<u8> = vec![0x80, 0x02];
        p.extend_from_slice(b"cposix\nsystem\n");
        p.extend_from_slice(b"X\x05\x00\x00\x00hello");
        p.extend_from_slice(&[0x85, 0x52, 0x2e]);
        let s = scan_pickle(&p);
        assert!(s.error.is_none(), "{:?}", s.error);
        let called = s.globals.iter().find(|g| g.name == "system").unwrap();
        assert!(called.called);
        let rep = scan_pickle_report(&p, "evil.pkl");
        assert_eq!(rep.verdict, Verdict::Malicious);
        assert!(rep.findings.iter().any(|f| f.rule == "PKL-001"));
    }

    #[test]
    fn detects_proto4_stack_global() {
        // PROTO 4, SHORT_BINUNICODE "nt", SHORT_BINUNICODE "system", STACK_GLOBAL,
        // SHORT_BINUNICODE "id", TUPLE1, REDUCE, STOP
        let mut p: Vec<u8> = vec![0x80, 0x04, 0x8c, 0x02];
        p.extend_from_slice(b"nt");
        p.push(0x8c);
        p.push(6);
        p.extend_from_slice(b"system");
        p.push(0x93);
        p.extend_from_slice(&[0x8c, 0x02]);
        p.extend_from_slice(b"id");
        p.extend_from_slice(&[0x85, 0x52, 0x2e]);
        let s = scan_pickle(&p);
        assert!(
            s.globals
                .iter()
                .any(|g| g.module == "nt" && g.name == "system" && g.called),
            "{:?}",
            s.globals
        );
    }

    #[test]
    fn benign_dict_is_clean() {
        let mut p: Vec<u8> = vec![0x80, 0x02, b'}'];
        p.extend_from_slice(b"X\x01\x00\x00\x00a");
        p.extend_from_slice(b"X\x01\x00\x00\x00b");
        p.extend_from_slice(b"s.");
        let rep = scan_pickle_report(&p, "ok.pkl");
        assert_eq!(rep.verdict, Verdict::Clean, "{:?}", rep.findings);
    }

    #[test]
    fn torch_like_rebuild_not_flagged() {
        let mut p: Vec<u8> = vec![0x80, 0x02];
        p.extend_from_slice(b"ccollections\nOrderedDict\n");
        p.extend_from_slice(b"R.");
        let rep = scan_pickle_report(&p, "ckpt.pkl");
        assert_eq!(rep.verdict, Verdict::Clean, "{:?}", rep.findings);
    }

    #[test]
    fn truncated_pickle_is_incomplete() {
        let p = vec![0x80, 0x02, b'c', b'p', b'o'];
        let rep = scan_pickle_report(&p, "bad.pkl");
        assert_eq!(rep.verdict, Verdict::Incomplete);
    }

    #[test]
    fn pytorch_zip_with_malicious_data_pkl_is_malicious() {
        use std::io::Write;
        let mut p: Vec<u8> = vec![0x80, 0x02];
        p.extend_from_slice(b"cposix\nsystem\n");
        p.extend_from_slice(b"X\x05\x00\x00\x00hello");
        p.extend_from_slice(&[0x85, 0x52, 0x2e]);

        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("archive/data.pkl", opts).unwrap();
            zw.write_all(&p).unwrap();
            zw.start_file("archive/version", opts).unwrap();
            zw.write_all(b"3\n").unwrap();
            zw.finish().unwrap();
        }
        let data = buf.into_inner();
        let rep = scan_zip(
            std::io::Cursor::new(data.clone()),
            data.len() as u64,
            "model.pt",
        );
        assert_eq!(rep.verdict, Verdict::Malicious, "{:?}", rep.findings);
        assert!(rep.findings.iter().any(|f| f.rule == "PKL-001"));
    }

    #[test]
    fn zip_slip_flagged() {
        use std::io::Write;
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("../../escape.txt", opts).unwrap();
            zw.write_all(b"x").unwrap();
            zw.start_file("a.txt", opts).unwrap();
            zw.write_all(b"x").unwrap();
            zw.finish().unwrap();
        }
        let data = buf.into_inner();
        let rep = scan_zip(
            std::io::Cursor::new(data.clone()),
            data.len() as u64,
            "evil.zip",
        );
        assert!(
            rep.findings.iter().any(|f| f.rule == "ZIP-001"),
            "{:?}",
            rep.findings
        );
    }
}
