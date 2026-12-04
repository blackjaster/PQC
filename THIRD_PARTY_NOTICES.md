# Third-party notices

This project has exactly one runtime dependency.

## cryptography

- Project: https://github.com/pyca/cryptography
- License: dual-licensed, Apache License 2.0 OR BSD 3-Clause (your choice)
- Used for: Ed25519 signing/verification (`aftq` update-guard feature),
  AES-256-GCM, X25519, HKDF, ML-KEM-768, and ML-DSA-65 (`aftq vault`
  feature). `cryptography` itself links against a vendored/linked copy of
  OpenSSL (or, on some platforms, LibreSSL/BoringSSL) for the classical
  primitives; see that project's own documentation and licensing for
  details of that dependency.

## Test-only dependency

- **pytest** (https://github.com/pytest-dev/pytest) — MIT License. Only
  needed to run `tests/test_aftq.py`; not required to use `aftq` itself.

No other third-party source code, models, or data are bundled with this
project.
