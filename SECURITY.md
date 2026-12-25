# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | ✅ |

## Reporting a vulnerability

Please **do not** open a public issue for a vulnerability in weightsentinel itself.

Use GitHub's private vulnerability reporting: **Security → Report a vulnerability** on
<https://github.com/Lem4d/weightsentinel/security/advisories/new>.

Include the version, the input file (or a minimal reproducer) and what happens. Because the tool parses hostile files on purpose, parser crashes, hangs and unbounded memory use on crafted inputs are in scope: they are denial-of-service bugs even though nothing is executed.

We aim to acknowledge reports within 7 days and to ship a fix or mitigation within 30 days for confirmed issues.

## Scope

In scope:

- Parser panics, infinite loops, out-of-memory or stack overflow triggered by a crafted GGUF, SafeTensors, pickle, ZIP, JSON or template input.
- Bypasses of a `CLEAN` verdict by a file that should be flagged (false negatives), when the pattern is documented in an issue.
- Remote scan (Hugging Face) problems: SSRF through repo names, unbounded downloads, credential leaks via `HF_TOKEN`.

Out of scope:

- The scanner never executes artifacts by design; a payload that would only run when you load the model in another program is not a weightsentinel vulnerability.
- Detection gaps that are explicitly listed under "Limitations" in the README (weight-level backdoors, stealthy gadget-only pickles, remote scans that stop at the header).

## Design guarantees relevant to reporters

- No `unsafe` code.
- All lengths read from files are bounded (strings 64 MiB, arrays 1e9 elements, ZIP entries 100k, pickle 512 MiB, configs 32 MiB).
- Pickle files are disassembled by a static opcode interpreter; templates are scanned as text and never rendered.
- The optional `HF_TOKEN` environment variable is only sent to `huggingface.co`.
