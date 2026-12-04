from __future__ import annotations

import hashlib
import json
import platform
import socket
import uuid
from dataclasses import dataclass
from pathlib import Path

from .. import AftqError

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
except ImportError as _exc:  # pragma: no cover - depends on installed version
    raise AftqError(
        "aftq's vault feature needs a 'cryptography' build with native "
        "ML-KEM (FIPS 203) and ML-DSA (FIPS 204) support. "
        "Run: pip install --upgrade 'cryptography>=45' "
        "and check 'python -c \"from cryptography.hazmat.primitives.asymmetric "
        "import mlkem, mldsa\"' succeeds."
    ) from _exc
from .common import b64, unb64

# -- these are the real NIST-standardized post-quantum algorithms -----------
# ML-KEM-768  = FIPS 203 (Kyber), used here for key encapsulation.
# ML-DSA-65   = FIPS 204 (Dilithium), used here for the owner's signatures.
KEM_ALG = "ML-KEM-768"
SIG_ALG = "ML-DSA-65"


def machine_fingerprint() -> str:
    """A best-effort, non-secret label for 'which machine is this'.

    This is NOT a security boundary by itself (anyone who can read this
    code can recompute or spoof it on a machine they control) -- it is
    only a human-friendly default label. The actual device limit is
    enforced cryptographically in container.py, using the device's
    private keys, not this string.
    """
    raw = "|".join([platform.system(), platform.machine(), socket.gethostname(), str(uuid.getnode())])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


@dataclass
class DeviceIdentity:
    """Keys that live on ONE device/user and never need to leave it.

    kem_private / x25519_private decrypt the vault's content key once the
    owner has authorized this device. Only the two matching *public* keys
    ever have to be sent anywhere.
    """

    label: str
    kem_private: mlkem.MLKEM768PrivateKey
    x25519_private: x25519.X25519PrivateKey

    @classmethod
    def generate(cls, label: str | None = None) -> "DeviceIdentity":
        return cls(
            label=label or machine_fingerprint(),
            kem_private=mlkem.MLKEM768PrivateKey.generate(),
            x25519_private=x25519.X25519PrivateKey.generate(),
        )

    @property
    def device_id(self) -> str:
        # Derived from the public keys themselves, so it's stable and
        # can't be spoofed independently of the keys it names.
        pub = self.kem_private.public_key().public_bytes_raw() + self.x25519_private.public_key().public_bytes_raw()
        return hashlib.sha256(pub).hexdigest()[:24]

    def save(self, path: Path) -> None:
        data = {
            "kind": "aftq-device-identity",
            "label": self.label,
            "kem_private_raw": b64(self.kem_private.private_bytes_raw()),
            "x25519_private_raw": b64(self.x25519_private.private_bytes_raw()),
        }
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        try:
            path.chmod(0o600)
        except OSError:
            pass  # best effort; not all filesystems support it

    @classmethod
    def load(cls, path: Path) -> "DeviceIdentity":
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("kind") != "aftq-device-identity":
            raise AftqError(f"{path} is not an aftq device identity file")
        return cls(
            label=data["label"],
            kem_private=mlkem.MLKEM768PrivateKey.from_seed_bytes(unb64(data["kem_private_raw"])),
            x25519_private=x25519.X25519PrivateKey.from_private_bytes(unb64(data["x25519_private_raw"])),
        )

    def request_blob(self) -> dict:
        """What you hand (or email) to the vault owner to get authorized."""
        return {
            "kind": "aftq-device-request",
            "label": self.label,
            "device_id": self.device_id,
            "kem_pub": b64(self.kem_private.public_key().public_bytes_raw()),
            "x25519_pub": b64(self.x25519_private.public_key().public_bytes_raw()),
        }


@dataclass
class OwnerIdentity:
    """The key that decides which devices may open a vault.

    Keep owner_identity.json offline / private. Only its public key ever
    gets embedded in a .aftq file.
    """

    label: str
    sig_private: mldsa.MLDSA65PrivateKey

    @classmethod
    def generate(cls, label: str = "owner") -> "OwnerIdentity":
        return cls(label=label, sig_private=mldsa.MLDSA65PrivateKey.generate())

    def save(self, path: Path) -> None:
        data = {
            "kind": "aftq-owner-identity",
            "label": self.label,
            "sig_private_raw": b64(self.sig_private.private_bytes_raw()),
        }
        path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        try:
            path.chmod(0o600)
        except OSError:
            pass

    @classmethod
    def load(cls, path: Path) -> "OwnerIdentity":
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("kind") != "aftq-owner-identity":
            raise AftqError(f"{path} is not an aftq owner identity file")
        return cls(
            label=data["label"],
            sig_private=mldsa.MLDSA65PrivateKey.from_seed_bytes(unb64(data["sig_private_raw"])),
        )

    def public_b64(self) -> str:
        return b64(self.sig_private.public_key().public_bytes_raw())
