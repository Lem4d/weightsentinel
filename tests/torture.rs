//! Deterministic mutation fuzzing of every engine: no input may panic and
//! every mutated file must produce one of the four regular verdicts.

use std::fs;
use std::io::{Cursor, Write};

use weightsentinel::scan::scan_file;
use weightsentinel::verdict::Verdict;

fn lcg(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *state
}

fn mutate(base: &[u8], state: &mut u64, rounds: usize) -> Vec<u8> {
    let mut b = base.to_vec();
    for _ in 0..rounds {
        if b.is_empty() {
            break;
        }
        match lcg(state) % 5 {
            0 => {
                let i = (lcg(state) as usize) % b.len();
                b[i] ^= 1 << (lcg(state) % 8);
            }
            1 => {
                let i = (lcg(state) as usize) % (b.len() + 1);
                b.insert(i, (lcg(state) & 0xff) as u8);
            }
            2 => {
                if b.len() > 2 {
                    let i = (lcg(state) as usize) % b.len();
                    let n = (((lcg(state) as usize) % 4) + 1).min(b.len() - i);
                    b.drain(i..i + n);
                }
            }
            3 => {
                let n = (lcg(state) as usize) % b.len();
                b.truncate(n.max(1));
            }
            _ => {
                let i = (lcg(state) as usize) % b.len();
                let v = b[i];
                b.push(v);
            }
        }
    }
    b
}

fn gguf_base() -> Vec<u8> {
    fn s(buf: &mut Vec<u8>, x: &str) {
        buf.extend_from_slice(&(x.len() as u64).to_le_bytes());
        buf.extend_from_slice(x.as_bytes());
    }
    let mut b = Vec::new();
    b.extend_from_slice(b"GGUF");
    b.extend_from_slice(&3u32.to_le_bytes());
    b.extend_from_slice(&1u64.to_le_bytes());
    b.extend_from_slice(&2u64.to_le_bytes());
    s(&mut b, "general.architecture");
    b.extend_from_slice(&8u32.to_le_bytes());
    s(&mut b, "llama");
    s(&mut b, "tokenizer.chat_template");
    b.extend_from_slice(&8u32.to_le_bytes());
    s(&mut b, "{{ messages }}");
    s(&mut b, "w");
    b.extend_from_slice(&1u32.to_le_bytes());
    b.extend_from_slice(&4u64.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    b.resize(b.len().div_ceil(32) * 32 + 16, 0);
    b
}

fn safetensors_base() -> Vec<u8> {
    let header = br#"{"w":{"dtype":"F32","shape":[4],"data_offsets":[0,16]}}"#;
    let mut b = Vec::new();
    b.extend_from_slice(&(header.len() as u64).to_le_bytes());
    b.extend_from_slice(header);
    b.extend_from_slice(&[0u8; 16]);
    b
}

fn pickle_base() -> Vec<u8> {
    let mut p: Vec<u8> = vec![0x80, 0x02];
    p.extend_from_slice(b"cposix\nsystem\n");
    p.extend_from_slice(b"X\x02\x00\x00\x00id");
    p.extend_from_slice(&[0x85, 0x52, 0x2e]);
    p
}

fn zip_base() -> Vec<u8> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut zw = zip::ZipWriter::new(&mut buf);
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("archive/data.pkl", opts).unwrap();
        zw.write_all(&pickle_base()).unwrap();
        zw.start_file("archive/version", opts).unwrap();
        zw.write_all(b"3\n").unwrap();
        zw.finish().unwrap();
    }
    buf.into_inner()
}

#[test]
fn mutation_fuzz_never_panics_and_keeps_valid_verdicts() {
    let bases: [(&str, Vec<u8>); 5] = [
        ("gguf", gguf_base()),
        ("safetensors", safetensors_base()),
        ("pkl", pickle_base()),
        ("pt", zip_base()),
        (
            "json",
            br#"{"chat_template":"{{ m }}","auto_map":{"X":"y"}}"#.to_vec(),
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    let mut state: u64 = 0x5EED_1234_ABCD_9876;
    let mut counts = [0usize; 4];

    for (ext, base) in &bases {
        for i in 0..80 {
            let data = mutate(base, &mut state, 1 + (i % 8));
            let path = dir.path().join(format!("m{i}.{ext}"));
            fs::write(&path, &data).unwrap();
            let rep = scan_file(&path);
            match rep.verdict {
                Verdict::Clean => counts[0] += 1,
                Verdict::Incomplete => counts[1] += 1,
                Verdict::Suspicious => counts[2] += 1,
                Verdict::Malicious => counts[3] += 1,
                Verdict::Error => {
                    panic!("mutant {path:?} produced ERROR verdict: {:?}", rep.findings)
                }
            }
        }
    }
    // The corpus must exercise more than one outcome, otherwise the fuzzer is
    // not mutating anything meaningful.
    assert!(counts[1] + counts[2] + counts[3] > 20, "counts={counts:?}");
}
