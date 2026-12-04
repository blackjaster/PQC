"""Accept a project directory or an archive. Archives are unpacked defensively
and never executed."""
from __future__ import annotations

import shutil
import stat
import tarfile
import zipfile
from pathlib import Path

from . import AftqError
from .util import sha256_file

MAX_FILES = 20_000
MAX_TOTAL_BYTES = 500 * 1024 * 1024


def _safe_target(root: Path, name: str) -> Path:
    norm = name.replace("\\", "/")
    if norm.startswith("/") or (len(norm) > 1 and norm[1] == ":"):
        raise AftqError(f"archive contains an absolute path: {name!r}")
    target = (root / norm).resolve()
    if target != root and root not in target.parents:
        raise AftqError(f"archive entry escapes the extraction directory: {name!r}")
    return target


def _copy_limited(src, target: Path, remaining: int) -> int:
    written = 0
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "wb") as out:
        while True:
            chunk = src.read(1 << 16)
            if not chunk:
                break
            written += len(chunk)
            if written > remaining:
                raise AftqError("archive exceeds the extraction size limit")
            out.write(chunk)
    return written


def extract_archive(archive: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    remaining = MAX_TOTAL_BYTES
    count = 0
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as zf:
            for info in zf.infolist():
                count += 1
                if count > MAX_FILES:
                    raise AftqError("archive contains too many entries")
                if stat.S_ISLNK(info.external_attr >> 16):
                    raise AftqError(f"archive contains a symbolic link: {info.filename!r}")
                target = _safe_target(root, info.filename)
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                with zf.open(info) as src:
                    remaining -= _copy_limited(src, target, remaining)
    elif tarfile.is_tarfile(archive):
        with tarfile.open(archive) as tf:
            for member in tf:
                count += 1
                if count > MAX_FILES:
                    raise AftqError("archive contains too many entries")
                target = _safe_target(root, member.name)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    raise AftqError(f"archive contains a link or special file: {member.name!r}")
                src = tf.extractfile(member)
                if src is None:
                    raise AftqError(f"cannot read archive member: {member.name!r}")
                with src:
                    remaining -= _copy_limited(src, target, remaining)
    else:
        raise AftqError("unsupported archive format (expected .zip or .tar[.gz|.bz2|.xz])")


def resolve_project(path: str, workspace: Path) -> Path:
    """Return a directory to analyze. Archives are unpacked under workspace."""
    source = Path(path).expanduser()
    if source.is_dir():
        return source.resolve()
    if not source.is_file():
        raise AftqError(f"project not found: {path}")
    stem = source.name.split(".")[0] or "project"
    dest = workspace / f"{stem}-{sha256_file(source)[:12]}"
    if not dest.exists():
        try:
            extract_archive(source, dest)
        except AftqError:
            shutil.rmtree(dest, ignore_errors=True)
            raise
        except (zipfile.BadZipFile, tarfile.TarError, OSError) as exc:
            shutil.rmtree(dest, ignore_errors=True)
            raise AftqError(f"cannot extract archive: {exc}") from exc
    entries = list(dest.iterdir())
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0].resolve()
    return dest.resolve()
