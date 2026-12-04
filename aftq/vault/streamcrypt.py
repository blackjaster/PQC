from __future__ import annotations

import struct
from typing import BinaryIO

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .. import AftqError

CHUNK_SIZE = 1 << 20  # 1 MiB plaintext per chunk
_LEN_FMT = ">I"  # 4-byte big-endian length prefix for each ciphertext chunk
_NONCE_PREFIX_LEN = 8
_COUNTER_LEN = 4  # -> 12-byte AES-GCM nonce total


def _nonce(prefix: bytes, counter: int) -> bytes:
    return prefix + struct.pack(">I", counter)


def encrypt_stream(src: BinaryIO, dst: BinaryIO, key: bytes, nonce_prefix: bytes) -> int:
    """Read plaintext from src, write length-prefixed AES-256-GCM chunks to dst.

    Returns the number of chunks written. Each chunk gets its own nonce
    (prefix + incrementing counter) so no nonce is ever reused under the
    same key, even across a huge file.
    """
    assert len(key) == 32
    assert len(nonce_prefix) == _NONCE_PREFIX_LEN
    aead = AESGCM(key)
    counter = 0
    while True:
        chunk = src.read(CHUNK_SIZE)
        if not chunk:
            break
        ct = aead.encrypt(_nonce(nonce_prefix, counter), chunk, None)
        dst.write(struct.pack(_LEN_FMT, len(ct)))
        dst.write(ct)
        counter += 1
    # A trailing empty chunk marks a clean end-of-stream, so truncation
    # (an attacker or a failed transfer cutting the file short) is
    # detectable instead of silently decrypting a partial result.
    end = aead.encrypt(_nonce(nonce_prefix, counter), b"", b"AFTQ-END")
    dst.write(struct.pack(_LEN_FMT, len(end)))
    dst.write(end)
    return counter + 1


def decrypt_stream(src: BinaryIO, dst: BinaryIO, key: bytes, nonce_prefix: bytes) -> None:
    assert len(key) == 32
    aead = AESGCM(key)
    counter = 0
    saw_end = False
    while True:
        header = src.read(4)
        if not header:
            break
        if len(header) != 4:
            raise AftqError("vault payload is truncated (partial length header)")
        (length,) = struct.unpack(_LEN_FMT, header)
        ct = src.read(length)
        if len(ct) != length:
            raise AftqError("vault payload is truncated (short chunk)")
        nonce = _nonce(nonce_prefix, counter)
        try:
            pt = aead.decrypt(nonce, ct, None)
        except Exception:  # noqa: BLE001
            try:
                pt = aead.decrypt(nonce, ct, b"AFTQ-END")
            except Exception as exc:  # noqa: BLE001
                raise AftqError(
                    "decryption failed: wrong key, or this .aftq file has "
                    "been tampered with / corrupted"
                ) from exc
            if pt != b"":
                raise AftqError("vault payload is corrupted (bad end marker)")
            saw_end = True
            counter += 1
            continue
        dst.write(pt)
        counter += 1
    if not saw_end:
        raise AftqError("vault payload is missing its end marker (truncated file?)")
