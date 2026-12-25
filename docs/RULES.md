# Detection rules

Generated with `weightsentinel rules` (v0.2.1).

```
Rule ID     Severity    Title
GGUF-000    incomplete  GGUF header could not be fully read
GGUF-001    medium      Malformed or unexpected GGUF header
GGUF-002    medium      File shorter than its tensor table implies (truncated download?)
GGUF-003    critical    Data hidden after the last tensor (trailing payload)
GGUF-004    info        Scan incomplete: weights not verified (remote) or unknown type
GGUF-005    medium      Unusual GGUF alignment
TPL-001     critical    Jinja template injection gadget
TPL-002     critical    Shell / code execution pattern in template or metadata
TPL-003     high        Agent hijack phrase in template or metadata
TPL-004     high        Invisible / control Unicode characters
TPL-005     low         Embedded URL (informational)
TPL-006     medium      Long base64-like blob embedded in text
ST-000      incomplete  Safetensors header could not be read
ST-001      high        Invalid safetensors header (bounds, JSON, 100 MiB cap)
ST-002      medium      Invalid tensor offsets, overlap or dtype/size mismatch
ST-003      critical    Data hidden after the last tensor (trailing payload)
ST-004      info        Remote scan incomplete: weights not downloaded
ST-005      info        Remote scan: safetensors header larger than fetched prefix
PKL-001     critical    Dangerous callable invoked at unpickle time
PKL-002     high        Dangerous callable imported but not invoked
PKL-003     medium      Pickle stream could not be fully parsed
PKL-004     medium      Pickle file above scan size limit
ZIP-000     incomplete  ZIP archive could not be opened
ZIP-001     high        Path traversal entry in archive
ZIP-002     medium      Duplicate archive entry (overlay / polyglot)
ZIP-003     high        Zip bomb compression ratio or absurd entry count
ZIP-004     high        Symlink entry in archive
ZIP-005     incomplete  Pickle entry could not be read
CFG-000     incomplete  Config is not valid JSON
CFG-001     high        auto_map declared (repository code execution)
CFG-002     high        trust_remote_code enabled
CFG-003     high        custom_pipelines declared (repository code execution)
CFG-004     high        Workflow node with code-execution semantics
CFG-005     incomplete  Config larger than 32 MiB, partially scanned
HF-000      incomplete  Hugging Face range request failed
HF-004      medium      Pickle-serialised weight files present in repository
LOCK-002    high        File changed since it was locked (size or sha256 mismatch)
LOCK-003    medium      Locked file is missing
LOCK-004    medium      Locked file could not be read
SYS-000     incomplete  File could not be read
SYS-001     incomplete  Unrecognised format
```
