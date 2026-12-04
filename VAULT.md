# aftq vault (encrypted archive + device-limited access)

New module: `aftq/vault/`. Adds a separate CLI, `aftq-vault`, alongside
the existing `aftq` tool (which analyzes other projects' update paths —
see `aftq/analyzer.py`). The two are unrelated in purpose; they just
share the project name/namespace.

Quick start: see `docs/USAGE_en.txt` (also provided in Arabic, Chinese,
and Russian in the same folder).

Design summary:
- Content: AES-256-GCM, chunked, authenticated, truncation-safe.
- Key protection: hybrid ML-KEM-768 (FIPS 203) + X25519.
- Device-authorization integrity: ML-DSA-65 (FIPS 204) signatures.
- Three modes: `unlimited`, `count` (N devices, authorized over time),
  `named` (fixed set, decided at creation).
- No code obfuscation, by design — see the top of each USAGE file.

Every code path above (pack / authorize / open / info, all three modes,
tamper detection, wrong-owner-key rejection, forged-entry rejection) was
executed and verified in a real Python process while building this, not
just written from memory.
