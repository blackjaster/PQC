from __future__ import annotations

import base64
import datetime as _dt
import json
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .. import AftqError


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text: str) -> bytes:
    try:
        return base64.b64decode(text.encode("ascii"))
    except Exception as exc:  # noqa: BLE001
        raise AftqError(f"corrupt base64 field in vault: {exc}") from exc


def now_iso() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")


def canonical_json(obj) -> bytes:
    """Deterministic encoding used for anything that gets signed or hashed."""
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")


def hkdf(secret: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(
        algorithm=hashes.SHA384(),
        length=length,
        salt=salt,
        info=info,
    ).derive(secret)


def random_bytes(n: int) -> bytes:
    return os.urandom(n)
