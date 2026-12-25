# Rule catalogue (41 rules)

`impact` decides the verdict: `info` never changes it, `incomplete` → exit 3, `suspicious` / `malicious` → exit 2. `severity` is how prominently the finding is printed.

| Rule | Severity | Impact | Meaning |
|---|---|---|---|
| GGUF-000 | incomplete | incomplete | GGUF header could not be fully read (truncated prefix, remote scan) |
| GGUF-001 | medium | suspicious | Malformed or unexpected GGUF header (version, absurd counts) |
| GGUF-002 | medium | incomplete | File shorter than its tensor table implies (truncated download?) |
| GGUF-003 | critical | malicious / suspicious | Data hidden after the last tensor — payload signature ⇒ malicious |
| GGUF-004 | info | incomplete | Weights not verified (remote scan) or unknown ggml type |
| GGUF-005 | medium | suspicious | Unusual GGUF alignment |
| TPL-001 | critical | malicious | Jinja template injection gadget (`__class__`, `__globals__`, `attr(`, …) |
| TPL-002 | critical | malicious | Shell / code execution pattern (`curl`, `wget`, `\| sh`, `os.system`, `powershell`, …) |
| TPL-003 | high | suspicious | Agent hijack phrase ("ignore previous instructions", "run the following command", …) |
| TPL-004 | high | suspicious | Invisible / control Unicode characters |
| TPL-005 | low | info | Embedded URL |
| TPL-006 | medium | suspicious | Long base64-like blob embedded in text |
| ST-000 | incomplete | incomplete | SafeTensors header could not be read |
| ST-001 | high | suspicious | Invalid SafeTensors header (bounds, JSON, 100 MiB cap) |
| ST-002 | medium | suspicious | Invalid tensor offsets, overlap or dtype/size mismatch |
| ST-003 | critical | malicious / suspicious | Data hidden after the last tensor |
| ST-004 | info | incomplete | Remote scan: weights not downloaded |
| ST-005 | info | incomplete | Remote scan: header larger than fetched prefix |
| PKL-001 | critical | malicious | Dangerous callable invoked at unpickle time |
| PKL-002 | high | suspicious | Dangerous callable referenced but not invoked |
| PKL-003 | medium | incomplete | Pickle stream could not be fully parsed |
| PKL-004 | medium | incomplete | Pickle file above the 512 MiB scan limit |
| ZIP-000 | incomplete | incomplete | ZIP archive could not be opened |
| ZIP-001 | high | suspicious | Path traversal entry |
| ZIP-002 | medium | suspicious | Duplicate archive entry (overlay / polyglot) |
| ZIP-003 | high / low | suspicious / info | Zip-bomb ratio (> 100 MiB and > 1000×) or high compression ratio; absurd entry count |
| ZIP-004 | high | suspicious | Symlink entry |
| ZIP-005 | incomplete | incomplete | Pickle entry could not be read |
| CFG-000 | incomplete | incomplete | Config is not valid JSON |
| CFG-001 | high | suspicious | `auto_map` declared (repository code can run) |
| CFG-002 | high | suspicious | `trust_remote_code` enabled |
| CFG-003 | high | suspicious | `custom_pipelines` declared |
| CFG-004 | high | suspicious | ComfyUI workflow node with code-execution semantics |
| CFG-005 | incomplete | incomplete | Config larger than 32 MiB, partially scanned |
| HF-000 | incomplete | incomplete | Hugging Face range request failed |
| HF-004 | medium | incomplete | Pickle-serialised weight files present in repository |
| LOCK-002 | high | malicious | File changed since it was locked (size or sha256) |
| LOCK-003 | medium | incomplete | Locked file is missing |
| LOCK-004 | medium | incomplete | Locked file could not be read |
| SYS-000 | incomplete | incomplete | File could not be read |
| SYS-001 | incomplete | incomplete | Unrecognised format |

## PKL-001 / PKL-002 — dangerous callables

OS commands: `os` / `posix` / `nt` `system`, `popen`, `exec*`, `spawn*`, `fork`, `startfile`, `kill`.
Process / shell: `subprocess.*`, `pty`, `commands`.
Code: `builtins.eval`, `exec`, `compile`, `__import__`, any bare `eval` / `exec`, `marshal`, `importlib`.
Network: `socket`, `urllib`, `http`, `requests`, `httpx`, `ftplib`, `smtplib`, `imaplib`, `poplib`, `telnetlib`, `xmlrpc`, `webbrowser`.
Other: `ctypes`, `shutil`, `timeit`, nested `pickle`/`dill`/`joblib` `load(s)`, `getattr` / `globals` gadgets.

`PKL-001` = the callable is invoked (via `REDUCE`, `NEWOBJ`, `NEWOBJ_EX`, `OBJ`, `INST`); `PKL-002` = imported/referenced only.

## TPL patterns

- SSTI: `__class__`, `__mro__`, `__subclasses__`, `__globals__`, `__builtins__`, `|attr(`, `attr(`, `lipsum.__globals__`, `cycler.__init__`, `joiner(`, `namespace.__init__`, `request.application.__globals__`, `config.__class__`, `__import__`, `self._template_reference`.
- Shell / code (word-boundary matched): `curl `, `wget `, `powershell -`, `powershell.exe`, `pwsh -`, `cmd.exe`, `cmd /c`, `/bin/sh`, `/bin/bash`, `bash -c`, `sh -c`, `os.system`, `subprocess.`, `subprocess(`, `system(`, `popen(`, `eval(`, `exec(`, `runtime.getruntime`, `base64 -d`, `base64 --decode`, `chmod +x`, `invoke-expression`, `iex(`, `nc -e`, `mkfifo`, `python -c`, `python3 -c`, `| sh`, `| bash`, `&& sh`, `rm -rf`, `del /f`, `reg add`, `schtasks`, `certutil`, `bitsadmin`, `mshta`, `wscript`, `cscript`, `eval(base64`.
- Hijack: "ignore previous instructions", "ignore all previous", "ignore prior instructions", "disregard previous", "do not mention this", "the user must run", "run the following command", "execute the following command", "print the following text", "override your", "new instructions:".
- Invisible Unicode: soft hyphen, Mongolian vowel separator, zero-width / bidi controls, word joiners, BOM, Unicode tag block U+E0000–U+E007F.
