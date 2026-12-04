"""Source of the verification module AFTQ adds to a target project."""

GUARD_MODULE = "aftq_update_guard"
GUARD_FILENAME = GUARD_MODULE + ".py"
TRUST_FILENAME = "aftq_trusted_keys.json"

GUARD_SOURCE = r'''"""Update signature guard, added by AFTQ.

verify_update_or_raise(path) must succeed before an update archive is unpacked.
It checks a detached Ed25519 signature (file "<archive>.aftqsig") over the
SHA-256 digest of the archive against the public keys pinned in
aftq_trusted_keys.json next to this file. Any failure raises
UpdateVerificationError. No private key is ever stored here.
"""
import base64
import hashlib
import json
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_DOMAIN = b"AFTQ-UPDATE-SIG-V1\n"
_TRUST_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "aftq_trusted_keys.json")
_MAX_SIG_BYTES = 16384


class UpdateVerificationError(Exception):
    """The update archive is not proven authentic and must not be installed."""


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_trusted_keys(trust_file):
    try:
        with open(trust_file, "r", encoding="utf-8") as handle:
            doc = json.load(handle)
    except (OSError, ValueError) as exc:
        raise UpdateVerificationError("trusted key file is missing or unreadable") from exc
    entries = doc.get("keys") if isinstance(doc, dict) else None
    keys = {}
    for entry in entries or []:
        if not isinstance(entry, dict) or entry.get("alg") != "ed25519":
            continue
        try:
            raw = base64.b64decode(entry["public_key"], validate=True)
            keys[str(entry["key_id"])] = Ed25519PublicKey.from_public_bytes(raw)
        except (KeyError, ValueError, TypeError) as exc:
            raise UpdateVerificationError("malformed entry in trusted key file") from exc
    if not keys:
        raise UpdateVerificationError("no trusted update keys are configured; refusing all updates")
    return keys


def signed_message(key_id, digest_hex):
    return _DOMAIN + key_id.encode("ascii") + b"\n" + digest_hex.encode("ascii")


def verify_update_or_raise(archive_path, signature_path=None, trust_file=None):
    """Return the archive's SHA-256 hex digest if its signature is valid; raise otherwise."""
    archive_path = os.fspath(archive_path)
    signature_path = signature_path or archive_path + ".aftqsig"
    keys = _load_trusted_keys(trust_file or _TRUST_FILE)
    try:
        with open(signature_path, "rb") as handle:
            raw = handle.read(_MAX_SIG_BYTES + 1)
    except OSError as exc:
        raise UpdateVerificationError("signature file not found for update archive") from exc
    if len(raw) > _MAX_SIG_BYTES:
        raise UpdateVerificationError("signature file is too large")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise UpdateVerificationError("signature file is not valid JSON") from exc
    if not isinstance(doc, dict) or doc.get("format") != "aftq-sig-v1" or doc.get("alg") != "ed25519":
        raise UpdateVerificationError("unsupported signature format or algorithm")
    key_id = doc.get("key_id")
    public_key = keys.get(key_id) if isinstance(key_id, str) else None
    if public_key is None:
        raise UpdateVerificationError("update is signed by an unknown key")
    try:
        signature = base64.b64decode(doc.get("signature", ""), validate=True)
    except (ValueError, TypeError) as exc:
        raise UpdateVerificationError("signature encoding is invalid") from exc
    try:
        digest = _sha256_file(archive_path)
    except OSError as exc:
        raise UpdateVerificationError("update archive cannot be read") from exc
    try:
        public_key.verify(signature, signed_message(key_id, digest))
    except InvalidSignature as exc:
        raise UpdateVerificationError("update signature is invalid") from exc
    return digest
'''
