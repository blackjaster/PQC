# aftq

Two independent tools that happen to share one package:

## 1. `aftq` — find and patch unsigned auto-update paths

Read-only static analysis of a project (Python-focused, with lighter support
for JS/TS/Rust/Go/etc. via build files and dependency lists). It looks for:

- what kind of project it is (wallet, web app, network node, CLI, desktop
  app, library) — from imports and declared dependencies, never from
  project/file/package names,
- update/install code paths that unpack an archive without checking who
  produced it,
- a few other static signals (weak hashes, pickle deserialization, disabled
  TLS verification, hardcoded-looking secrets, network I/O).

It then proposes a concrete, reviewable plan: a small guard module
(`aftq_update_guard.py`) that verifies an Ed25519 signature over the update
archive before it's unpacked, a `aftq_trusted_keys.json` naming which keys
are trusted, and a minimal patch to the sink function to call the guard
first. Nothing is written to disk without a plan being reviewed, and every
applied plan can be reverted byte-for-byte.

Nothing here executes the analyzed project's code, and nothing is sent
anywhere — see `aftq/analyzer.py`'s own docstring.

```bash
pip install -e .
aftq demo ./demo-project            # a tiny sample project to try this on
aftq analyze ./demo-project         # see what aftq finds
aftq keygen ./release-keys          # your signing key (keep it offline)
aftq plan ./demo-project --trust-key ./release-keys/aftq-release-key.pub.json -o plan.json
aftq apply ./demo-project --plan plan.json
# ... later, when you actually ship an update:
aftq sign ./dist/update.zip --key ./release-keys/aftq-release-key.pem
# and if you ever need to back out:
aftq revert ./demo-project --plan-id <id from plan.json>
```

## 2. `aftq vault` — encrypted `.aftq` archives with device-limited access

A separate feature, unrelated in purpose to the above (it just lives under
the same `aftq` name). Packs a file, an existing `.zip`/`.rar`, or a whole
folder into one encrypted `.aftq` file, using a hybrid of **ML-KEM-768**
(FIPS 203 / "Kyber") and X25519 for key protection, **ML-DSA-65** (FIPS 204 /
"Dilithium") for tamper-evident device authorization, and AES-256-GCM for
the content itself. Three device-limit modes: `unlimited`, `count` (N
devices, authorized over time), `named` (a fixed set decided up front).

Full walkthrough: `docs/USAGE_en.txt` (also in Arabic, Chinese, and Russian
in the same folder).

```bash
aftq vault owner-init  --out owner.json
aftq vault device-init --out device.json --label my-laptop
aftq vault pack ./my_folder -o archive.aftq --owner owner.json \
    --mode named --device-request device.request.json
aftq vault open archive.aftq -o ./restored --device device.json
```

This project does not obfuscate its own code, and won't on request — see
the top of each `docs/USAGE_*.txt` file for why.

## Install

```bash
pip install -e ".[test]"
```

Needs `cryptography>=45` built with native ML-KEM/ML-DSA support (the
vault feature only; the update-guard feature only needs Ed25519, available
in any reasonably recent `cryptography`).

## Tests

```bash
pytest
```

See `tests/test_aftq.py` — every test exercises real code paths (signing,
verifying, patching, applying, reverting, packing, opening, tamper
attempts), not just data-shape assertions.

## Project layout

```
aftq/
  analyzer.py        read-only project analysis
  intake.py           safe archive/folder intake for analyze()
  planner.py           turns an analysis + trusted keys into a reviewable plan
  applier.py            applies / reverts a plan on disk
  signing.py             release-side: generate keys, sign archives
  guard_template.py       the verification module source that gets installed
  sample.py                writes a small demo project
  cli.py                    `aftq` command-line entry point
  vault/                     the separate encrypted-archive feature (see above)
tests/test_aftq.py
docs/USAGE_{ar,en,zh,ru}.txt   vault usage guide, four languages
SECURITY.md
THIRD_PARTY_NOTICES.md
```

## License

MIT — see `LICENSE`.
"# PQC" 
