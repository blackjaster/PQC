"""Writes a small, self-contained demo project: a toy wallet CLI whose
auto-updater unpacks a downloaded zip without checking who signed it.

This exists so people can see what aftq finds and changes before pointing
it at a real project, and so the test suite has something realistic (but
tiny and harmless) to analyze, plan, and patch against.
"""
from __future__ import annotations

from pathlib import Path

from . import AftqError

_PYPROJECT = '''\
[project]
name = "demo-wallet"
version = "0.1.0"
description = "Toy wallet CLI used to demonstrate aftq (NOT real software)."
dependencies = ["web3"]

[project.scripts]
demo-wallet = "demo_wallet.cli:main"
'''

_INIT = '"""Demo wallet package used to showcase aftq."""\n'

_WALLET = '''\
"""Pretend wallet logic. No real keys or networks are involved anywhere
in this file -- it exists only to look like wallet code to aftq's
(weak, name-based) classifier, for demo purposes."""


def derive_address(mnemonic: str) -> str:
    """Pretend to derive an address from a mnemonic phrase."""
    return "0x" + "".join(f"{ord(c):02x}" for c in mnemonic)[:40]


def sign_transaction(mnemonic: str, tx: dict) -> str:
    """Pretend to sign a transaction. Not a real signature scheme."""
    return "signed:" + derive_address(mnemonic) + ":" + str(tx.get("amount", 0))
'''

_UPDATER = '''\
"""Auto-update logic for demo-wallet.

This is the part aftq is meant to find: it downloads nothing itself (no
network code, to keep the demo self-contained) but it DOES unpack an
update archive without checking who produced it -- exactly the kind of
install-time integrity gap aftq looks for.
"""
import os
import zipfile


def apply_update(archive_path):
    """Unpack a downloaded update archive over this package's directory."""
    target_dir = os.path.dirname(os.path.abspath(__file__))
    with zipfile.ZipFile(archive_path) as zf:
        zf.extractall(target_dir)
    return target_dir
'''

_CLI = '''\
"""Command-line entry point for the demo wallet (not wired to apply_update
by default -- this file only exists so aftq recognizes a console-script
entry point, same as a real CLI tool would have)."""
import argparse


def main():
    parser = argparse.ArgumentParser(prog="demo-wallet")
    parser.add_argument("command", choices=["address", "sign"])
    parser.parse_args()
    print("this is a demo; see demo_wallet/wallet.py and demo_wallet/updater.py")


if __name__ == "__main__":
    main()
'''

_FILES = {
    "pyproject.toml": _PYPROJECT,
    "demo_wallet/__init__.py": _INIT,
    "demo_wallet/wallet.py": _WALLET,
    "demo_wallet/updater.py": _UPDATER,
    "demo_wallet/cli.py": _CLI,
}


def write_sample_project(dest: Path) -> Path:
    dest = Path(dest)
    if dest.exists() and any(dest.iterdir()):
        raise AftqError(f"{dest} already exists and is not empty")
    for rel, content in _FILES.items():
        path = dest / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return dest
