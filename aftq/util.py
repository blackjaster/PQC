from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import AftqError


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_join(root: Path, rel: str) -> Path:
    """Join rel onto root and refuse anything that resolves outside root."""
    root = root.resolve()
    target = (root / rel).resolve()
    if target != root and root not in target.parents:
        raise AftqError(f"path escapes the project directory: {rel!r}")
    return target


def compute_plan_id(changes: list) -> str:
    """Identifier bound to the exact file changes; this is what the user approves."""
    material = [
        [c["path"], c["action"], c.get("before_sha256"),
         sha256_bytes(c["after_content"].encode("utf-8"))]
        for c in changes
    ]
    return sha256_bytes(json.dumps(material, separators=(",", ":")).encode("utf-8"))[:16]
