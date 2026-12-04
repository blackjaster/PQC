from __future__ import annotations

import io
import json
import shutil
import struct
import tarfile
import tempfile
import uuid
import zipfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import AftqError
from .common import b64, canonical_json, hkdf, now_iso, random_bytes, unb64
from .identity import KEM_ALG, SIG_ALG, DeviceIdentity, OwnerIdentity
from .streamcrypt import decrypt_stream, encrypt_stream

MAGIC = b"AFTQ1\x00"
HEADER_LEN_FMT = ">I"

# Recognisable "this file is a finished archive, just wrap it" extensions.
# Anything else is treated as a folder and tar'd first.
_PASSTHROUGH_EXTS = {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz"}


# --------------------------------------------------------------------------- #
# packing
# --------------------------------------------------------------------------- #
def pack(
    input_path: Path,
    output_path: Path,
    owner: OwnerIdentity,
    *,
    limit_mode: str = "unlimited",  # "unlimited" | "count" | "named"
    max_devices: int | None = None,
    device_requests: list[dict] | None = None,
) -> dict:
    """Create a new .aftq vault from a file, an existing archive, or a folder.

    limit_mode:
      "unlimited" - anyone holding the single distribution key can open it
                    on as many devices as they like.
      "count"     - up to max_devices devices may be authorized, ever
                    (via authorize_device, which can be called later).
      "named"     - authorize exactly the devices in device_requests now,
                    and never add more (max_devices is set to len(requests)).
    """
    if limit_mode not in {"unlimited", "count", "named"}:
        raise AftqError("limit_mode must be 'unlimited', 'count', or 'named'")
    if limit_mode == "count":
        if not max_devices:
            raise AftqError("limit_mode='count' requires max_devices >= 1")
        if device_requests and len(device_requests) > max_devices:
            raise AftqError(
                f"got {len(device_requests)} device requests but max_devices={max_devices}"
            )
    if limit_mode == "named":
        if not device_requests:
            raise AftqError("limit_mode='named' requires at least one device request")
        max_devices = len(device_requests)

    input_path = Path(input_path)
    if not input_path.exists():
        raise AftqError(f"input not found: {input_path}")

    content_key = random_bytes(32)
    nonce_prefix = random_bytes(8)
    vault_id = str(uuid.uuid4())

    devices: list[dict] = []
    if limit_mode in {"count", "named"} and device_requests:
        for req in device_requests:
            devices.append(_authorize_entry(req, content_key, owner, vault_id))

    owner_escrow = None
    if limit_mode == "count":
        # Lets the owner authorize MORE devices later (up to max_devices)
        # without needing any already-authorized device online. Only the
        # owner's own private key can ever unwrap this copy.
        seed = owner.sig_private.private_bytes_raw()[:32]
        escrow_key = hkdf(seed, salt=vault_id.encode(), info=b"AFTQ-OWNER-ESCROW-v1")
        escrow_nonce = random_bytes(12)
        owner_escrow = {
            "nonce": b64(escrow_nonce),
            "ct": b64(AESGCM(escrow_key).encrypt(escrow_nonce, content_key, None)),
        }

    distribution_key_b64 = None
    if limit_mode == "unlimited":
        # One shared keypair; its PRIVATE half is handed out-of-band to
        # anyone allowed to open the vault, instead of per-device entries.
        dist_priv = x25519.X25519PrivateKey.generate()
        dist_kem = mlkem.MLKEM768PrivateKey.generate()
        ss_kem, ct_kem = dist_kem.public_key().encapsulate()
        eph = x25519.X25519PrivateKey.generate()
        ss_x = eph.exchange(dist_priv.public_key())
        unwrap_key = hkdf(ss_kem + ss_x, salt=vault_id.encode(), info=b"AFTQ-DIST-WRAP-v1")
        nonce = random_bytes(12)
        wrapped = AESGCM(unwrap_key).encrypt(nonce, content_key, None)
        devices.append(
            {
                "device_id": "*",
                "kem_ciphertext": b64(ct_kem),
                "x25519_eph_pub": b64(eph.public_key().public_bytes_raw()),
                "wrapped_key_nonce": b64(nonce),
                "wrapped_key_ct": b64(wrapped),
                "added_at": now_iso(),
                "label": "unlimited-distribution-key",
            }
        )
        devices[-1]["signature"] = b64(_sign_entry(owner, devices[-1]))
        distribution_key_b64 = {
            "kind": "aftq-distribution-key",
            "note": "Give this file ONLY to people/devices you want to be able to open the vault.",
            "kem_private_raw": b64(dist_kem.private_bytes_raw()),
            "x25519_private_raw": b64(dist_priv.private_bytes_raw()),
        }

    is_folder = input_path.is_dir()
    use_passthrough = (not is_folder) and input_path.suffix.lower() in _PASSTHROUGH_EXTS

    header = {
        "magic": "AFTQ1",
        "vault_id": vault_id,
        "created": now_iso(),
        "kem_alg": KEM_ALG,
        "sig_alg": SIG_ALG,
        "owner_label": owner.label,
        "owner_sig_pub": owner.public_b64(),
        "limit_mode": limit_mode,
        "max_devices": max_devices,
        "devices": devices,
        "_owner_escrow": owner_escrow,
        "payload": {
            "nonce_prefix": b64(nonce_prefix),
            "original_name": input_path.name,
            "is_folder": is_folder,
            "passthrough": use_passthrough,
        },
    }

    output_path = Path(output_path)
    with tempfile.NamedTemporaryFile(delete=False, dir=output_path.parent) as tmp:
        tmp_path = Path(tmp.name)
        _write_header(tmp, header)
        if is_folder:
            with _tar_folder_stream(input_path) as stream:
                encrypt_stream(stream, tmp, content_key, nonce_prefix)
        else:
            with open(input_path, "rb") as src:
                encrypt_stream(src, tmp, content_key, nonce_prefix)
    tmp_path.replace(output_path)

    return {"vault_id": vault_id, "distribution_key": distribution_key_b64}


def authorize_device(vault_path: Path, device_request: dict, owner: OwnerIdentity) -> None:
    """Add one more device to a 'count' vault, in place, if there's room."""
    header, payload_offset = _read_header(vault_path)
    if header["limit_mode"] == "unlimited":
        raise AftqError("this vault has no device limit; nothing to authorize")
    if header["limit_mode"] == "named":
        raise AftqError("this vault's device list was fixed at creation time")
    if header["owner_sig_pub"] != owner.public_b64():
        raise AftqError("this owner key does not match the key this vault was created with")

    max_devices = header["max_devices"]
    existing = header["devices"]
    if any(d["device_id"] == device_request["device_id"] for d in existing):
        raise AftqError("this device is already authorized for this vault")
    if max_devices is not None and len(existing) >= max_devices:
        raise AftqError(f"device limit reached ({len(existing)}/{max_devices})")

    # We need the content key to wrap it for the new device, which means
    # decrypting it via any ALREADY-authorized device's entry is not
    # possible from the owner side alone -- so the owner identity itself
    # also holds a standing "owner key" entry created at pack() time only
    # when limit_mode='count'. Re-derive via the escrowed owner entry.
    content_key = _owner_escrow_unwrap(header, owner)
    new_entry = _authorize_entry(device_request, content_key, owner, header["vault_id"])
    header["devices"].append(new_entry)

    _rewrite_header_in_place(vault_path, header, payload_offset)


def open_vault(
    vault_path: Path,
    output_path: Path,
    *,
    device: DeviceIdentity | None = None,
    distribution_key: dict | None = None,
) -> dict:
    header, payload_offset = _read_header(vault_path)
    owner_pub = mldsa.MLDSA65PublicKey.from_public_bytes(unb64(header["owner_sig_pub"]))

    content_key = None
    matched_label = None
    if header["limit_mode"] == "unlimited":
        if not distribution_key:
            raise AftqError("this vault needs the distribution key file to open")
        entry = header["devices"][0]
        _verify_entry_signature(owner_pub, entry)
        dist_kem = mlkem.MLKEM768PrivateKey.from_seed_bytes(unb64(distribution_key["kem_private_raw"]))
        dist_x = x25519.X25519PrivateKey.from_private_bytes(unb64(distribution_key["x25519_private_raw"]))
        content_key = _unwrap_with(entry, dist_kem, dist_x, header["vault_id"], entry["device_id"])
        matched_label = entry.get("label")
    else:
        if not device:
            raise AftqError("this vault needs a device identity to open")
        for entry in header["devices"]:
            if entry["device_id"] == device.device_id:
                _verify_entry_signature(owner_pub, entry)
                content_key = _unwrap_with(
                    entry, device.kem_private, device.x25519_private, header["vault_id"], entry["device_id"]
                )
                matched_label = entry.get("label", device.label)
                break
        if content_key is None:
            raise AftqError(
                "this device is not authorized for this vault "
                "(ask the vault owner to run 'authorize' with your device request)"
            )

    nonce_prefix = unb64(header["payload"]["nonce_prefix"])
    output_path = Path(output_path)
    is_folder = header["payload"]["is_folder"]

    with open(vault_path, "rb") as f:
        f.seek(payload_offset)
        if is_folder:
            with tempfile.NamedTemporaryFile() as tmp_tar:
                decrypt_stream(f, tmp_tar, content_key, nonce_prefix)
                tmp_tar.flush()
                tmp_tar.seek(0)
                output_path.mkdir(parents=True, exist_ok=True)
                with tarfile.open(fileobj=tmp_tar, mode="r:") as tf:
                    tf.extractall(output_path, filter="data")
        else:
            with open(output_path, "wb") as out:
                decrypt_stream(f, out, content_key, nonce_prefix)

    return {
        "vault_id": header["vault_id"],
        "opened_as": matched_label,
        "original_name": header["payload"]["original_name"],
    }


def info(vault_path: Path) -> dict:
    header, _ = _read_header(vault_path)
    return {
        "vault_id": header["vault_id"],
        "created": header["created"],
        "owner_label": header["owner_label"],
        "limit_mode": header["limit_mode"],
        "max_devices": header["max_devices"],
        "devices_used": len(header["devices"]),
        "device_labels": [d.get("label", d["device_id"]) for d in header["devices"]],
        "original_name": header["payload"]["original_name"],
        "is_folder": header["payload"]["is_folder"],
        "kem_alg": header["kem_alg"],
        "sig_alg": header["sig_alg"],
    }


# --------------------------------------------------------------------------- #
# internals
# --------------------------------------------------------------------------- #
def _authorize_entry(request: dict, content_key: bytes, owner: OwnerIdentity, vault_id: str) -> dict:
    device_kem_pub = mlkem.MLKEM768PublicKey.from_public_bytes(unb64(request["kem_pub"]))
    device_x_pub = x25519.X25519PublicKey.from_public_bytes(unb64(request["x25519_pub"]))

    ss_kem, ct_kem = device_kem_pub.encapsulate()
    eph = x25519.X25519PrivateKey.generate()
    ss_x = eph.exchange(device_x_pub)
    unwrap_key = hkdf(
        ss_kem + ss_x,
        salt=vault_id.encode(),
        info=b"AFTQ-DEVICE-WRAP-v1:" + request["device_id"].encode(),
    )
    nonce = random_bytes(12)
    wrapped = AESGCM(unwrap_key).encrypt(nonce, content_key, None)

    entry = {
        "device_id": request["device_id"],
        "label": request.get("label", request["device_id"]),
        "kem_ciphertext": b64(ct_kem),
        "x25519_eph_pub": b64(eph.public_key().public_bytes_raw()),
        "wrapped_key_nonce": b64(nonce),
        "wrapped_key_ct": b64(wrapped),
        "added_at": now_iso(),
    }
    entry["signature"] = b64(_sign_entry(owner, entry))
    return entry


def _sign_entry(owner: OwnerIdentity, entry: dict) -> bytes:
    material = {k: v for k, v in entry.items() if k != "signature"}
    return owner.sig_private.sign(canonical_json(material))


def _verify_entry_signature(owner_pub: mldsa.MLDSA65PublicKey, entry: dict) -> None:
    material = {k: v for k, v in entry.items() if k != "signature"}
    try:
        owner_pub.verify(unb64(entry["signature"]), canonical_json(material))
    except Exception as exc:  # noqa: BLE001
        raise AftqError(
            "device authorization signature is invalid -- this vault's "
            "device table has been tampered with"
        ) from exc


def _unwrap_with(entry: dict, kem_priv, x_priv, vault_id: str, device_id: str) -> bytes:
    ss_kem = kem_priv.decapsulate(unb64(entry["kem_ciphertext"]))
    eph_pub = x25519.X25519PublicKey.from_public_bytes(unb64(entry["x25519_eph_pub"]))
    ss_x = x_priv.exchange(eph_pub)
    unwrap_key = hkdf(
        ss_kem + ss_x,
        salt=vault_id.encode(),
        info=b"AFTQ-DEVICE-WRAP-v1:" + device_id.encode()
        if device_id != "*"
        else b"AFTQ-DIST-WRAP-v1",
    )
    try:
        return AESGCM(unwrap_key).decrypt(unb64(entry["wrapped_key_nonce"]), unb64(entry["wrapped_key_ct"]), None)
    except Exception as exc:  # noqa: BLE001
        raise AftqError("could not unwrap the content key with this device's keys") from exc


def _owner_escrow_unwrap(header: dict, owner: OwnerIdentity) -> bytes:
    # For 'count' vaults we keep a second, owner-only wrapped copy of the
    # content key so new devices can be authorized later without needing
    # any existing device online. It is wrapped under a key only the
    # owner's identity can derive (signing key is reused as a KEM seed).
    if "_owner_escrow" not in header:
        raise AftqError("this vault has no owner escrow entry; it may predate escrow support")
    escrow = header["_owner_escrow"]
    seed = owner.sig_private.private_bytes_raw()[:32]
    unwrap_key = hkdf(seed, salt=header["vault_id"].encode(), info=b"AFTQ-OWNER-ESCROW-v1")
    try:
        return AESGCM(unwrap_key).decrypt(unb64(escrow["nonce"]), unb64(escrow["ct"]), None)
    except Exception as exc:  # noqa: BLE001
        raise AftqError("owner key does not match this vault's escrow entry") from exc


def _write_header(fh, header: dict) -> None:
    fh.write(MAGIC)
    blob = canonical_json(header)
    fh.write(struct.pack(HEADER_LEN_FMT, len(blob)))
    fh.write(blob)


def _read_header(vault_path: Path) -> tuple[dict, int]:
    with open(vault_path, "rb") as f:
        magic = f.read(len(MAGIC))
        if magic != MAGIC:
            raise AftqError(f"{vault_path} is not an .aftq vault (bad magic)")
        (length,) = struct.unpack(HEADER_LEN_FMT, f.read(4))
        blob = f.read(length)
        if len(blob) != length:
            raise AftqError("vault header is truncated")
        header = json.loads(blob.decode("utf-8"))
        offset = len(MAGIC) + 4 + length
    return header, offset


def _rewrite_header_in_place(vault_path: Path, header: dict, old_payload_offset: int) -> None:
    vault_path = Path(vault_path)
    with tempfile.NamedTemporaryFile(delete=False, dir=vault_path.parent) as tmp:
        tmp_path = Path(tmp.name)
        _write_header(tmp, header)
        with open(vault_path, "rb") as src:
            src.seek(old_payload_offset)
            shutil.copyfileobj(src, tmp)
    tmp_path.replace(vault_path)


class _tar_folder_stream:
    """Tar a folder into a temp file and hand back a readable file object."""

    def __init__(self, folder: Path):
        self.folder = folder
        self._tmp = None

    def __enter__(self):
        self._tmp = tempfile.TemporaryFile()
        with tarfile.open(fileobj=self._tmp, mode="w:") as tf:
            tf.add(self.folder, arcname=self.folder.name)
        self._tmp.seek(0)
        return self._tmp

    def __exit__(self, *exc):
        if self._tmp:
            self._tmp.close()
