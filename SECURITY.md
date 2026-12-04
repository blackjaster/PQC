# Security

## Reporting an issue

Open an issue in this repository's tracker, or email the maintainer listed
in `pyproject.toml`. Please don't open a public issue for a vulnerability
that's actively exploitable against real deployments of a project that
used `aftq apply` — email first.

## Design principles (both features)

- No code obfuscation, ever, for any reason. See the top of
  `docs/USAGE_en.txt`. Security here comes from reviewable cryptography,
  not from hiding what the code does.
- Every destructive action on disk (`apply`, `authorize`, pack/open) either
  refuses on a hash/signature mismatch, or is reversible with an exact
  byte-for-byte record of what changed.
- Nothing in `aftq/analyzer.py` executes the analyzed project's code or
  sends anything over the network.

## `aftq` (update-guard) — threat model

Protects against: an attacker who can replace or tamper with an update
archive in transit or at rest (compromised mirror, MITM without TLS,
tampered local cache) before it's unpacked by the patched sink function.

Does **not** protect against:
- a compromised release-signing key (`aftq-release-key.pem`) — treat it
  like a production secret; `aftq keygen` refuses to write it inside a
  git repository as one small guardrail, but that's not a substitute for
  proper key storage (HSM, offline machine, etc. for anything real),
- a project whose update path aftq could not auto-integrate (see
  `plan['sinks_skipped']` / `analysis['questions']`) — those need manual
  review and patching,
- vulnerabilities in the rest of the target project unrelated to the
  specific update path aftq patched.

## `aftq vault` — threat model

Protects against: anyone without the relevant private keys reading the
archive's contents, and anyone without the owner's signing key forging a
device authorization or raising a device limit.

Does **not** protect against:
- someone copying a device's `device.json` (or the `unlimited` mode's
  distribution key file) itself — that person inherits that device's
  access. These files are bearer secrets; treat them like passwords,
- revocation after the fact — there's no phone-home server or kill
  switch; an authorized device can decrypt its vault offline, forever,
- traffic analysis or metadata (vault file size, device count, labels in
  plaintext in the header) — only the archive's *content* is confidential.

Full details and honest limitations: see the "HONEST LIMITATIONS" /
equivalent section at the end of each `docs/USAGE_*.txt`.

## Cryptographic primitives in use

| Purpose | Algorithm | Standard |
|---|---|---|
| Update-archive signatures | Ed25519 | RFC 8032 |
| Vault content encryption | AES-256-GCM | NIST SP 800-38D |
| Vault key encapsulation | ML-KEM-768 (+ X25519 hybrid) | FIPS 203 |
| Vault device-authorization signatures | ML-DSA-65 | FIPS 204 |
| Key derivation | HKDF-SHA384 | RFC 5869 |

All of the above come from the `cryptography` package's own implementations
(OpenSSL-backed for the classical primitives; `cryptography`'s own Rust
implementation for ML-KEM/ML-DSA). This project implements no cryptographic
primitives itself — only the protocol logic (what gets signed, what gets
wrapped for whom, in what order).
