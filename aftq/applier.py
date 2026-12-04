"""Apply a plan's changes to disk, keeping exactly what's needed to put
every byte back. Nothing here decides WHAT to change -- see planner.py."""
from __future__ import annotations

import base64
import json
from pathlib import Path

from . import AftqError
from .util import compute_plan_id, safe_join, sha256_bytes, sha256_file

MANIFEST_DIR = ".aftq/applied"


def _manifest_path(project_root: Path, plan_id: str) -> Path:
    return project_root / MANIFEST_DIR / f"{plan_id}.json"


def apply_plan(project_root: Path, plan: dict, *, force: bool = False) -> Path:
    """Write every change in plan['changes'] to disk and record a manifest
    that revert_plan() can use to undo exactly this application.

    Refuses (unless force=True) if any target file has changed since the
    plan was built (its current sha256 no longer matches before_sha256),
    since applying blind in that case could silently discard someone
    else's edit.
    """
    project_root = Path(project_root).resolve()
    recomputed = compute_plan_id(plan["changes"])
    if recomputed != plan["plan_id"]:
        raise AftqError(
            "this plan's id does not match its own changes (plan was edited "
            "after it was generated); re-run 'aftq plan' instead of hand-editing it"
        )

    targets = []
    for change in plan["changes"]:
        target = safe_join(project_root, change["path"])
        current = sha256_file(target) if target.exists() else None
        if not force and current != change["before_sha256"]:
            raise AftqError(
                f"{change['path']} has changed since the plan was built "
                f"(expected sha256 {change['before_sha256']!r}, found {current!r}); "
                "re-run 'aftq plan', or pass force=True if you're sure"
            )
        targets.append(target)

    manifest_entries = []
    for change, target in zip(plan["changes"], targets):
        before_bytes = target.read_bytes() if target.exists() else None
        manifest_entries.append({
            "path": change["path"],
            "before_b64": base64.b64encode(before_bytes).decode("ascii") if before_bytes is not None else None,
            "after_sha256": sha256_bytes(change["after_content"].encode("utf-8")),
        })

    manifest_path = _manifest_path(project_root, plan["plan_id"])
    if manifest_path.exists() and not force:
        raise AftqError(f"plan {plan['plan_id']} was already applied (see {manifest_path})")
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps({
        "plan_id": plan["plan_id"],
        "project_root": str(project_root),
        "entries": manifest_entries,
    }, indent=2), encoding="utf-8")

    # Only touch real files after the manifest is safely on disk, so a
    # crash mid-way never leaves changes with no way to revert them.
    for change, target in zip(plan["changes"], targets):
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(change["after_content"], encoding="utf-8")

    return manifest_path


def revert_plan(project_root: Path, plan_id: str, *, force: bool = False) -> None:
    project_root = Path(project_root).resolve()
    manifest_path = _manifest_path(project_root, plan_id)
    if not manifest_path.exists():
        raise AftqError(f"no applied-plan record for {plan_id} under {project_root}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    for entry in manifest["entries"]:
        target = safe_join(project_root, entry["path"])
        current = sha256_file(target) if target.exists() else None
        if not force and current != entry["after_sha256"]:
            raise AftqError(
                f"{entry['path']} was modified after aftq patched it "
                f"(expected sha256 {entry['after_sha256']!r}, found {current!r}); "
                "revert manually, or pass force=True to overwrite those edits"
            )

    for entry in manifest["entries"]:
        target = safe_join(project_root, entry["path"])
        if entry["before_b64"] is None:
            if target.exists():
                target.unlink()
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(base64.b64decode(entry["before_b64"]))

    manifest_path.rename(manifest_path.with_suffix(".json.reverted"))


def list_applied(project_root: Path) -> list[dict]:
    project_root = Path(project_root).resolve()
    manifest_dir = project_root / MANIFEST_DIR
    if not manifest_dir.exists():
        return []
    out = []
    for path in sorted(manifest_dir.glob("*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        out.append({"plan_id": doc["plan_id"], "files": [e["path"] for e in doc["entries"]]})
    return out
