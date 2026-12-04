"""Turn an analysis (from analyzer.analyze) plus a set of trusted release
keys into a concrete list of file changes. Nothing here touches disk --
see applier.py for that. The plan is what a human reviews and approves."""
from __future__ import annotations

import json
from pathlib import Path

from . import AftqError
from .guard_template import GUARD_FILENAME, GUARD_SOURCE, TRUST_FILENAME
from .util import compute_plan_id, sha256_bytes, sha256_file


def _sha_of(path: Path) -> str | None:
    return sha256_file(path) if path.exists() else None


def _insert_points(source: str, function: str, def_lineno: int, archive_param: str) -> tuple[list[tuple[int, str]], bool]:
    """Return [(0-based-line-index, text-to-insert), ...] plus whether an
    'import aftq_update_guard' already exists, by re-parsing the function
    independently of the analyzer (planner must not trust stale line info
    blindly -- it re-derives everything it needs from the source itself)."""
    import ast

    tree = ast.parse(source)
    target = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                and node.name == function and node.lineno == def_lineno:
            target = node
            break
    if target is None:
        raise AftqError(
            f"function '{function}' at line {def_lineno} was not found; "
            "the file may have changed since it was analyzed -- re-run 'aftq analyze'"
        )
    body = target.body
    is_docstring = (
        isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    )
    first_stmt = body[1] if is_docstring and len(body) > 1 else body[0]
    indent = " " * first_stmt.col_offset
    guard_call = f"{indent}verify_update_or_raise({archive_param})\n"
    inserts = [(first_stmt.lineno - 1, guard_call)]

    already_imported = any(
        isinstance(n, ast.ImportFrom) and n.module == "aftq_update_guard"
        for n in ast.walk(tree)
    )
    if not already_imported:
        top_imports = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
        import_line = "from aftq_update_guard import verify_update_or_raise\n"
        if top_imports:
            insert_at = max(n.end_lineno for n in top_imports)
        else:
            insert_at = 0
        inserts.append((insert_at, import_line))
    return inserts, already_imported


def _patch_source(source: str, function: str, def_lineno: int, archive_param: str) -> str:
    inserts, _ = _insert_points(source, function, def_lineno, archive_param)
    lines = source.splitlines(keepends=True)
    for line_index, text in sorted(inserts, key=lambda t: -t[0]):
        lines.insert(line_index, text)
    return "".join(lines)


def build_plan(
    project_root: Path,
    analysis: dict,
    trust_entries: list[dict],
    *,
    guard_dir: str | None = None,
) -> dict:
    """guard_dir: where to put aftq_update_guard.py / aftq_trusted_keys.json,
    relative to project_root. Defaults to the project root itself."""
    if not trust_entries:
        raise AftqError("at least one trusted release key is required to build a plan "
                        "(see 'aftq keygen' and pass the resulting *.pub.json)")

    project_root = Path(project_root)
    auto = [s for s in analysis["update_sinks"] if s["auto_integrable"]]
    if not auto:
        raise AftqError(
            "no automatically-integrable update path was found by 'aftq analyze' "
            "(see analysis['update_sinks'] for files found but not auto-integrable, "
            "and analysis['questions']['integration_points'] for manual guidance)"
        )

    guard_rel_dir = Path(guard_dir) if guard_dir else Path(".")
    guard_path = project_root / guard_rel_dir / GUARD_FILENAME
    trust_path = project_root / guard_rel_dir / TRUST_FILENAME

    changes = [
        {
            "path": str((guard_rel_dir / GUARD_FILENAME)),
            "action": "create" if not guard_path.exists() else "update",
            "before_sha256": _sha_of(guard_path),
            "after_content": GUARD_SOURCE,
        },
        {
            "path": str((guard_rel_dir / TRUST_FILENAME)),
            "action": "create" if not trust_path.exists() else "update",
            "before_sha256": _sha_of(trust_path),
            "after_content": json.dumps({"keys": trust_entries}, indent=2) + "\n",
        },
    ]

    covered, skipped = [], []
    for sink in analysis["update_sinks"]:
        if not sink["auto_integrable"]:
            skipped.append(sink)
            continue
        sink_path = project_root / sink["file"]
        try:
            original = sink_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise AftqError(f"cannot read {sink_path}: {exc}") from exc
        patched = _patch_source(original, sink["function"], sink["line"], sink["archive_param"])
        changes.append({
            "path": sink["file"],
            "action": "patch",
            "before_sha256": sha256_bytes(original.encode("utf-8")),
            "after_content": patched,
            "function": sink["function"],
        })
        covered.append(sink)

    plan = {
        "project_root": str(project_root.resolve()),
        "guard_dir": str(guard_rel_dir),
        "changes": changes,
        "sinks_covered": [{"file": s["file"], "function": s["function"]} for s in covered],
        "sinks_skipped": [{"file": s["file"], "function": s["function"], "blockers": s["blockers"]}
                          for s in skipped],
    }
    plan["plan_id"] = compute_plan_id(changes)
    return plan
