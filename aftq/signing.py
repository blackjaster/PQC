"""Release-side helpers: create a signing key and sign update archives.
The private key never goes into a project, a plan, or a log."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import AftqError
from .util import sha256_bytes, sha256_file

DOMAIN = b"AFTQ-UPDATE-SIG-V1\n"
PRIVATE_NAME = "aftq-release-key.pem"
PUBLIC_NAME = "aftq-release-key.pub.json"


def _raw_public(private_key) -> bytes:
    return private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id_for(raw_public: bytes) -> str:
    return sha256_bytes(raw_public)[:16]


def generate_keypair(out_dir: Path, passphrase: bytes | None):
    out_dir = out_dir.resolve()
    if any((d / ".git").exists() for d in [out_dir, *out_dir.parents]):
        raise AftqError("refusing to write a signing key inside a git repository; "
                        "choose a directory outside any project")
    out_dir.mkdir(parents=True, exist_ok=True)
    private_path = out_dir / PRIVATE_NAME
    public_path = out_dir / PUBLIC_NAME
    if private_path.exists() or public_path.exists():
        raise AftqError(f"a key already exists in {out_dir}; refusing to overwrite it")
    key = Ed25519PrivateKey.generate()
    encryption = (serialization.BestAvailableEncryption(passphrase) if passphrase
                  else serialization.NoEncryption())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption)
    fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(pem)

    raw_public = _raw_public(key)
    public_entry = {
        "format": "aftq-sig-v1",
        "alg": "ed25519",
        "key_id": key_id_for(raw_public),
        "public_key": base64.b64encode(raw_public).decode("ascii"),
    }
    public_path.write_text(json.dumps(public_entry, indent=2) + "\n", encoding="utf-8")
    return private_path, public_path


def load_private_key(path: Path, passphrase: bytes | None) -> Ed25519PrivateKey:
    path = Path(path)
    try:
        pem = path.read_bytes()
    except OSError as exc:
        raise AftqError(f"cannot read signing key: {exc}") from exc
    try:
        key = serialization.load_pem_private_key(pem, password=passphrase)
    except (ValueError, TypeError) as exc:
        raise AftqError(
            "cannot load signing key (wrong passphrase, or not an aftq release key)"
        ) from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise AftqError(f"{path} is not an Ed25519 private key")
    return key


def load_public_entry(path: Path) -> dict:
    """Read a *.pub.json file produced by generate_keypair into a trust-file entry."""
    path = Path(path)
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise AftqError(f"cannot read public key file {path}: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("alg") != "ed25519" or "public_key" not in doc:
        raise AftqError(f"{path} is not an aftq ed25519 public key file")
    # re-derive key_id from the key material itself rather than trusting the
    # file's own claim, so a tampered key_id field can't smuggle in a key
    # under someone else's name.
    raw = base64.b64decode(doc["public_key"], validate=True)
    return {"alg": "ed25519", "key_id": key_id_for(raw), "public_key": doc["public_key"]}


def signed_message(key_id: str, digest_hex: str) -> bytes:
    """Must match aftq_update_guard.signed_message() exactly -- see guard_template.py."""
    return DOMAIN + key_id.encode("ascii") + b"\n" + digest_hex.encode("ascii")


def sign_archive(archive_path: Path, private_key: Ed25519PrivateKey, out_path: Path | None = None) -> Path:
    """Write "<archive>.aftqsig" (or out_path) in the format aftq_update_guard expects."""
    archive_path = Path(archive_path)
    digest_hex = sha256_file(archive_path)
    raw_public = _raw_public(private_key)
    key_id = key_id_for(raw_public)
    signature = private_key.sign(signed_message(key_id, digest_hex))
    doc = {
        "format": "aftq-sig-v1",
        "alg": "ed25519",
        "key_id": key_id,
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    sig_path = Path(out_path) if out_path else archive_path.with_name(archive_path.name + ".aftqsig")
    sig_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return sig_path
