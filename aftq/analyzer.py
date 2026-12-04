"""Static, read-only analysis. Nothing here imports or executes project code,
and nothing is sent anywhere."""
from __future__ import annotations

import ast
import json
import os
import re
import tomllib
from collections import Counter
from pathlib import Path

from . import __version__

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", ".tox",
             ".mypy_cache", ".pytest_cache", "dist", "build", "target", ".aftq"}
MAX_PARSE_BYTES = 1_000_000
LANG_EXT = {".py": "Python", ".js": "JavaScript", ".mjs": "JavaScript", ".ts": "TypeScript",
            ".tsx": "TypeScript", ".rs": "Rust", ".go": "Go", ".c": "C", ".cpp": "C++",
            ".cc": "C++", ".java": "Java", ".kt": "Kotlin", ".cs": "C#", ".swift": "Swift"}
PARSED_BUILD = {"pyproject.toml", "setup.py", "package.json", "Cargo.toml", "go.mod"}
LISTED_BUILD = {"setup.cfg", "CMakeLists.txt", "Makefile", "pom.xml", "build.gradle",
                "build.gradle.kts", "Pipfile"}

CATEGORY_LABELS = {
    "wallet": "cryptocurrency wallet / key-management software",
    "network_node": "network node / network service",
    "web_app": "web application / HTTP service",
    "desktop_app": "desktop GUI application",
    "cli": "command-line tool",
    "library": "library (no entry point found)",
}
_CATEGORY_NAMES = {
    "wallet": {"bip32", "bip32utils", "mnemonic", "bip_utils", "bitcoinlib", "python_bitcoinlib",
               "web3", "eth_account", "eth_keys", "hdwallet", "pycoin", "solana", "solders",
               "bitcoinjs_lib", "ethers", "bitcoin"},
    "web_app": {"flask", "django", "fastapi", "starlette", "aiohttp", "tornado", "bottle",
                "pyramid", "sanic", "express", "koa", "next", "actix_web", "axum", "rocket", "gin"},
    "desktop_app": {"pyqt5", "pyqt6", "pyside2", "pyside6", "wxpython", "wx", "kivy", "tkinter",
                    "electron", "tauri", "pygobject"},
    "network_node": {"libp2p", "py_libp2p", "twisted", "kademlia", "go_libp2p", "tendermint"},
    "cli": {"argparse", "click", "typer", "clap", "cobra", "commander", "yargs"},
}
NAME_SIGNALS = {name: cat for cat, names in _CATEGORY_NAMES.items() for name in names}

ARCHIVE_OPENERS = {"zipfile.ZipFile", "tarfile.open", "shutil.unpack_archive"}
NET_OUT = {"urllib.request.urlopen", "urllib.request.urlretrieve", "requests.get", "requests.post",
           "requests.request", "httpx.get", "httpx.post", "http.client.HTTPConnection",
           "http.client.HTTPSConnection"}
NET_LISTEN = {"asyncio.start_server", "socketserver.TCPServer", "socketserver.ThreadingTCPServer",
              "http.server.HTTPServer", "http.server.ThreadingHTTPServer"}
CRYPTO_MODULES = {"cryptography", "nacl", "Crypto", "Cryptodome", "ecdsa", "hashlib", "hmac",
                  "secrets", "ssl"}
UPDATE_HINT = re.compile(r"(update|upgrade|install|patch)", re.I)
SECRET_FUNC = re.compile(r"(mnemonic|seed|private_?key|keystore|wallet|backup)", re.I)
WALLET_IDENT = re.compile(r"(mnemonic|sign_transaction|derive_(key|address)|keystore)", re.I)
SECRET_VAR = re.compile(r"(passw(or)?d|passphrase|secret|api_?key|private_?key|auth_?token|mnemonic)", re.I)
_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _norm(name: str) -> str:
    return name.strip().lower().replace("-", "_").replace(".", "_")


def _d(value) -> dict:
    return value if isinstance(value, dict) else {}


class _Ctx:
    def __init__(self, root: Path):
        self.root = root
        self.scores: dict = {}
        self.evidence: dict = {}
        self.seen: set = set()
        self.build_files: list = []
        self.dependencies: dict = {}
        self.entry_points: list = []
        self.signals: dict = {}
        self.update_sinks: list = []
        self.languages: Counter = Counter()
        self.unparsed: list = []
        self.ident_hits = 0

    def rel(self, path: Path) -> str:
        return path.relative_to(self.root).as_posix()

    def score(self, cat, points, key, file, line, detail):
        if (cat, key) in self.seen:
            return
        self.seen.add((cat, key))
        self.scores[cat] = self.scores.get(cat, 0) + points
        self.evidence.setdefault(cat, []).append(
            {"file": file, "line": line, "detail": detail, "weight": points})

    def signal(self, kind, file, line, detail):
        self.signals.setdefault(kind, []).append({"file": file, "line": line, "detail": detail})

    def dep(self, name, file):
        norm = _norm(name)
        files = self.dependencies.setdefault(norm, [])
        if file not in files:
            files.append(file)
        cat = NAME_SIGNALS.get(norm)
        if cat:
            self.score(cat, 2, "dep:" + norm, file, None, f"declares dependency '{name}'")


def iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS
                             and not os.path.islink(os.path.join(dirpath, d)))
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            if path.is_symlink() or not path.is_file():
                continue
            yield path


def _read(path: Path):
    try:
        if path.stat().st_size > MAX_PARSE_BYTES:
            return None
        return path.read_bytes().decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None


# ---------------------------------------------------------------- build files

def _parse_pyproject(ctx, rel, text):
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        ctx.unparsed.append(rel)
        return
    project = _d(data.get("project"))
    for item in project.get("dependencies") or []:
        match = _REQ.match(str(item))
        if match:
            ctx.dep(match.group(1), rel)
    for group in ("scripts", "gui-scripts"):
        for name, target in _d(project.get(group)).items():
            ctx.entry_points.append({"file": rel, "kind": group, "name": name, "target": str(target)})
            if group == "gui-scripts":
                ctx.score("desktop_app", 3, "gui-script", rel, None, "declares a GUI entry point")
            else:
                ctx.score("cli", 2, "console-script", rel, None, "declares a console script")
    poetry = _d(_d(data.get("tool")).get("poetry"))
    for name in _d(poetry.get("dependencies")):
        if name.lower() != "python":
            ctx.dep(name, rel)
    for name, target in _d(poetry.get("scripts")).items():
        ctx.entry_points.append({"file": rel, "kind": "scripts", "name": name, "target": str(target)})
        ctx.score("cli", 2, "console-script", rel, None, "declares a console script")


def _parse_setup_py(ctx, rel, text):
    try:
        tree = ast.parse(text.lstrip("\ufeff"))
    except (SyntaxError, ValueError):
        ctx.unparsed.append(rel)
        return
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == "install_requires" \
                and isinstance(node.value, (ast.List, ast.Tuple)):
            for element in node.value.elts:
                if isinstance(element, ast.Constant) and isinstance(element.value, str):
                    match = _REQ.match(element.value)
                    if match:
                        ctx.dep(match.group(1), rel)
        if isinstance(node, ast.keyword) and node.arg == "entry_points":
            ctx.entry_points.append({"file": rel, "kind": "setup.py entry_points",
                                     "name": "", "target": "(not evaluated)"})


def _parse_package_json(ctx, rel, text):
    try:
        data = _d(json.loads(text))
    except ValueError:
        ctx.unparsed.append(rel)
        return
    for group in ("dependencies", "devDependencies"):
        for name in _d(data.get(group)):
            ctx.dep(name, rel)
    for key in ("main", "bin"):
        if data.get(key):
            ctx.entry_points.append({"file": rel, "kind": "package.json " + key, "name": key,
                                     "target": json.dumps(data[key])})


def _parse_cargo(ctx, rel, text):
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        ctx.unparsed.append(rel)
        return
    for name in _d(data.get("dependencies")):
        ctx.dep(name, rel)
    for item in data.get("bin") or []:
        ctx.entry_points.append({"file": rel, "kind": "cargo bin",
                                 "name": str(_d(item).get("name", "")), "target": ""})


def _parse_go_mod(ctx, rel, text):
    for match in re.finditer(r"^\s*(?:require\s+)?([\w./\-]+)\s+v\d", text, re.M):
        ctx.dep(match.group(1).rsplit("/", 1)[-1], rel)


def _parse_requirements(ctx, rel, text):
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = _REQ.match(line)
        if match:
            ctx.dep(match.group(1), rel)


# ---------------------------------------------------------------- python code

def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def _alias_map(tree) -> dict:
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    aliases[alias.asname] = alias.name
                else:
                    top = alias.name.split(".")[0]
                    aliases[top] = top
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return aliases


def _resolve(node, aliases):
    dotted = _dotted(node)
    if not dotted:
        return None
    head, _, rest = dotted.partition(".")
    base = aliases.get(head)
    if base is None:
        return dotted
    return base + ("." + rest if rest else "")


def _write_mode(call) -> bool:
    mode = call.args[1] if len(call.args) > 1 else next(
        (k.value for k in call.keywords if k.arg == "mode"), None)
    return isinstance(mode, ast.Constant) and isinstance(mode.value, str) \
        and any(ch in mode.value for ch in "wax+")


def _is_main_guard(test) -> bool:
    return (isinstance(test, ast.Compare) and isinstance(test.left, ast.Name)
            and test.left.id == "__name__" and len(test.comparators) == 1
            and isinstance(test.comparators[0], ast.Constant)
            and test.comparators[0].value == "__main__")


def _analyze_function(ctx, rel, stem, fn, aliases):
    args = fn.args
    params = {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}
    archive_param = None
    opener = None
    extracts = writes = guarded = False
    for node in ast.walk(fn):
        if not isinstance(node, ast.Call):
            continue
        name = _resolve(node.func, aliases)
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else None
        if name in ARCHIVE_OPENERS:
            opener = opener or name
            if archive_param is None and node.args and isinstance(node.args[0], ast.Name) \
                    and node.args[0].id in params:
                archive_param = node.args[0].id
            if name == "shutil.unpack_archive":
                extracts = True
        if attr in ("extractall", "extract"):
            extracts = True
        if attr in ("write_text", "write_bytes") or (name == "open" and _write_mode(node)):
            writes = True
        if (name or "").endswith("verify_update_or_raise"):
            guarded = True

    if SECRET_FUNC.search(fn.name) and writes:
        ctx.signal("secret_write", rel, fn.lineno,
                   f"function '{fn.name}' writes to disk and its name suggests key or backup material")
    if WALLET_IDENT.search(fn.name) and ctx.ident_hits < 2:
        ctx.ident_hits += 1
        ctx.score("wallet", 1, "ident:" + fn.name, rel, fn.lineno,
                  f"function name '{fn.name}' (weak, name-based indicator)")

    if not (opener and extracts):
        return
    purpose = bool(UPDATE_HINT.search(fn.name) or UPDATE_HINT.search(stem))
    blockers = []
    if guarded:
        blockers.append("already calls verify_update_or_raise")
    if not purpose:
        blockers.append("purpose not confirmed: neither the function nor the module name "
                        "indicates an update/install path")
    if archive_param is None:
        blockers.append("the archive path is not a plain function parameter")
    elif any(isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.id == archive_param
             for n in ast.walk(fn)):
        blockers.append(f"parameter '{archive_param}' is reassigned inside the function")
    if fn.body[0].lineno == fn.lineno:
        blockers.append("single-line function body")
    ctx.update_sinks.append({
        "file": rel, "function": fn.name, "line": fn.lineno, "opener": opener,
        "archive_param": archive_param, "purpose_confirmed": purpose,
        "already_guarded": guarded, "auto_integrable": not blockers, "blockers": blockers,
    })


def _analyze_python(ctx, path, rel, text):
    try:
        tree = ast.parse(text.lstrip("\ufeff"))
    except (SyntaxError, ValueError):
        ctx.unparsed.append(rel)
        return
    aliases = _alias_map(tree)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            modules = [node.module]
        else:
            continue
        for module in modules:
            top = module.split(".")[0]
            imported.add(top)
            cat = NAME_SIGNALS.get(_norm(top))
            if cat:
                ctx.score(cat, 3, "import:" + _norm(top), rel, node.lineno, f"imports '{top}'")
            if top in CRYPTO_MODULES:
                ctx.signal("crypto_usage", rel, node.lineno, f"imports '{module}'")

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _resolve(node.func, aliases)
            attr = node.func.attr if isinstance(node.func, ast.Attribute) else None
            if name in NET_OUT:
                ctx.signal("net_out", rel, node.lineno, f"calls {name}")
            if name in NET_LISTEN or (attr == "listen" and "socket" in imported):
                ctx.signal("net_listen", rel, node.lineno, f"opens a listening endpoint ({name or attr})")
                ctx.score("network_node", 3, "listen:" + rel, rel, node.lineno,
                          "opens a listening network endpoint")
            if name in ("hashlib.md5", "hashlib.sha1"):
                ctx.signal("weak_hash", rel, node.lineno, f"calls {name}")
            if name in ("pickle.load", "pickle.loads"):
                ctx.signal("unsafe_deserialization", rel, node.lineno, f"calls {name}")
            if name == "ssl._create_unverified_context" or any(
                    k.arg == "verify" and isinstance(k.value, ast.Constant) and k.value.value is False
                    for k in node.keywords):
                ctx.signal("tls_verification_disabled", rel, node.lineno,
                           "TLS certificate verification is switched off")
        elif isinstance(node, ast.Assign):
            value = node.value
            if isinstance(value, ast.Constant) and isinstance(value.value, str) \
                    and len(value.value) >= 8 and " " not in value.value:
                for target in node.targets:
                    target_name = target.id if isinstance(target, ast.Name) else (
                        target.attr if isinstance(target, ast.Attribute) else None)
                    if target_name and SECRET_VAR.search(target_name):
                        ctx.signal("hardcoded_secret", rel, node.lineno,
                                   f"string literal assigned to '{target_name}' (value not shown)")
        elif isinstance(node, ast.If) and _is_main_guard(node.test):
            ctx.entry_points.append({"file": rel, "kind": "__main__ guard", "name": "",
                                     "target": f"line {node.lineno}"})
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _analyze_function(ctx, rel, path.stem, node, aliases)


# ---------------------------------------------------------------- questions

def _questions(ctx, roles):
    assets, adversaries, points, missing = [], [], [], []
    role_by_cat = {role["category"]: role for role in roles}
    sig = ctx.signals
    confirmed = [s for s in ctx.update_sinks if s["purpose_confirmed"]]
    unclear = [s for s in ctx.update_sinks if not s["purpose_confirmed"]]

    def sink_evidence(sinks):
        return [{"file": s["file"], "line": s["line"],
                 "detail": f"function '{s['function']}' unpacks an archive via {s['opener']}"}
                for s in sinks]

    if confirmed:
        assets.append({"asset": "Integrity and authenticity of the code or content installed "
                                "by the update/install path",
                       "status": "confirmed", "evidence": sink_evidence(confirmed)})
        adversaries.append({
            "adversary": "Anyone able to replace or alter the archive before it is unpacked: "
                         "a network attacker, a compromised download host or mirror, or a "
                         "tampered local download",
            "basis": "the install path unpacks an archive without any authenticity check"
                     + ("; the project also downloads over the network" if sig.get("net_out") else "")})
        for s in confirmed:
            points.append({"file": s["file"], "line": s["line"], "function": s["function"],
                           "measure": "verify the update signature before unpacking",
                           "automation": "automatic" if s["auto_integrable"] else "manual",
                           "notes": s["blockers"]})
        missing.append("How update archives are built, hosted and delivered (the release "
                       "pipeline is not visible in this source tree).")
        missing.append("Who will hold the release signing key, and where it will be stored.")
    if unclear:
        assets.append({"asset": "Content unpacked from archives whose purpose is unclear",
                       "status": "undetermined", "evidence": sink_evidence(unclear)})
        missing.append("Whether the archive extraction listed above handles trusted or "
                       "untrusted input.")
    if "wallet" in role_by_cat:
        role = role_by_cat["wallet"]
        assets.append({"asset": "Private keys / seed material managed by the wallet",
                       "status": role["status"], "evidence": role["evidence"]})
        adversaries.append({
            "adversary": "Anyone who obtains a copy of the key store or backup (device theft, "
                         "cloud sync, malware with file-read access)",
            "basis": "wallet libraries are in use"})
        missing.append("Which network(s) the wallet targets and which signature scheme that "
                       "network requires.")
        if not sig.get("secret_write"):
            missing.append("Where and in what format key material and backups are stored.")
    if sig.get("secret_write"):
        assets.append({"asset": "Possible key or backup material written to disk",
                       "status": "undetermined", "evidence": sig["secret_write"]})
        for item in sig["secret_write"]:
            points.append({"file": item["file"], "line": item["line"], "function": "",
                           "measure": "encrypt the file before it is written",
                           "automation": "manual", "notes": [item["detail"]]})
    if sig.get("hardcoded_secret"):
        assets.append({"asset": "Credential-like string literals in source",
                       "status": "undetermined", "evidence": sig["hardcoded_secret"]})
        adversaries.append({"adversary": "Anyone with read access to the repository or a "
                                         "distributed build",
                            "basis": "credential-like literals are embedded in source files"})
        for item in sig["hardcoded_secret"]:
            points.append({"file": item["file"], "line": item["line"], "function": "",
                           "measure": "move the secret out of source code",
                           "automation": "manual", "notes": [item["detail"]]})
    if sig.get("net_out") or sig.get("net_listen"):
        evidence = (sig.get("net_out") or []) + (sig.get("net_listen") or [])
        assets.append({"asset": "Data exchanged over the network", "status": "undetermined",
                       "evidence": evidence})
        adversaries.append({
            "adversary": "Passive and active network attackers; for data that must stay "
                         "confidential for years, also an adversary recording traffic now to "
                         "decrypt later",
            "basis": "the code opens network connections or listening endpoints"})
        missing.append("How sensitive the transmitted data is and for how long it must stay "
                       "confidential (this decides whether record-now-decrypt-later matters).")
    if "web_app" in role_by_cat:
        missing.append("What user data the web application stores, and where (database, "
                       "sessions, files).")
    if not assets:
        missing.append("No protected asset could be identified from static evidence. Describe "
                       "what the project stores, transmits or installs.")
    other = sorted(lang for lang in ctx.languages if lang != "Python")
    if other:
        missing.append("Source in " + ", ".join(other) + " was inventoried through build files "
                       "and dependencies only; its data flows were not analysed.")
    if ctx.unparsed:
        missing.append("Some files could not be parsed (see unparsed_files).")
    return {"assets": assets, "adversaries": adversaries, "integration_points": points,
            "missing_information": missing}


# ---------------------------------------------------------------- entry point

def analyze(root: Path) -> dict:
    root = root.resolve()
    ctx = _Ctx(root)
    file_count = 0
    for path in iter_files(root):
        file_count += 1
        rel = ctx.rel(path)
        name = path.name
        ext = path.suffix.lower()
        if ext in LANG_EXT:
            ctx.languages[LANG_EXT[ext]] += 1
        if name in PARSED_BUILD or name in LISTED_BUILD:
            ctx.build_files.append(rel)
        if name == "__main__.py":
            ctx.entry_points.append({"file": rel, "kind": "__main__.py", "name": "", "target": ""})
        if rel.endswith("src/main.rs"):
            ctx.entry_points.append({"file": rel, "kind": "rust main", "name": "", "target": ""})
        is_req = name.startswith("requirements") and ext == ".txt"
        if is_req:
            ctx.build_files.append(rel)
        if not (name in PARSED_BUILD or is_req or ext in (".py", ".go")):
            continue
        text = _read(path)
        if text is None:
            ctx.unparsed.append(rel)
            continue
        if name == "pyproject.toml":
            _parse_pyproject(ctx, rel, text)
        elif name == "setup.py":
            _parse_setup_py(ctx, rel, text)
        elif name == "package.json":
            _parse_package_json(ctx, rel, text)
        elif name == "Cargo.toml":
            _parse_cargo(ctx, rel, text)
        elif name == "go.mod":
            _parse_go_mod(ctx, rel, text)
        elif is_req:
            _parse_requirements(ctx, rel, text)
        elif ext == ".py":
            _analyze_python(ctx, path, rel, text)
        elif ext == ".go" and re.search(r"^package main\b", text, re.M):
            ctx.entry_points.append({"file": rel, "kind": "go main package", "name": "", "target": ""})

    if ctx.build_files and ctx.languages and not ctx.entry_points:
        ctx.score("library", 3, "no-entry", ctx.build_files[0], None,
                  "build file present, but no entry point, script or __main__ was found")

    ranked = sorted(ctx.scores.items(), key=lambda kv: (-kv[1], kv[0]))
    roles = [{"category": cat, "label": CATEGORY_LABELS[cat], "score": score,
              "status": "confirmed" if score >= 5 else "probable",
              "evidence": ctx.evidence[cat]} for cat, score in ranked if score >= 3]
    weak = [{"category": cat, "label": CATEGORY_LABELS[cat], "score": score,
             "evidence": ctx.evidence[cat]} for cat, score in ranked if score < 3]
    auto = [s for s in ctx.update_sinks if s["auto_integrable"]]
    if auto:
        reason = "a Python update/install path with a verifiable archive parameter was found"
    elif ctx.update_sinks:
        reason = "archive-extraction code was found, but it cannot be patched safely (see blockers)"
    elif ctx.languages.get("Python"):
        reason = "no Python update/install path was found"
    else:
        reason = "automated integration is implemented for Python projects only"

    return {
        "aftq_version": __version__,
        "project_root": str(root),
        "file_count": file_count,
        "languages": dict(ctx.languages),
        "build_files": sorted(set(ctx.build_files)),
        "dependencies": {name: files for name, files in sorted(ctx.dependencies.items())},
        "entry_points": ctx.entry_points,
        "classification": {
            "primary": roles[0]["category"] if roles else "undetermined",
            "roles": roles,
            "weak_indicators": weak,
            "note": "Project, directory and package names are not used as evidence.",
        },
        "signals": ctx.signals,
        "update_sinks": ctx.update_sinks,
        "questions": _questions(ctx, roles),
        "unparsed_files": sorted(set(ctx.unparsed)),
        "automated_integration": {"available": bool(auto), "reason": reason},
    }


# ---------------------------------------------------------------- report

def cite(item) -> str:
    return f"`{item['file']}:{item['line']}`" if item.get("line") else f"`{item['file']}`"


def _evidence_lines(items, limit=8):
    lines = [f"  - {cite(item)}: {item.get('detail', '')}" for item in items[:limit]]
    if len(items) > limit:
        lines.append(f"  - ... and {len(items) - limit} more (see analysis.json)")
    return lines


def render_report(a: dict) -> str:
    out = ["# AFTQ analysis report", "",
           f"- Project: `{a['project_root']}`",
           f"- Files inspected: {a['file_count']} (read-only; no project code was executed)",
           "- Languages: " + (", ".join(f"{k} ({v})" for k, v in sorted(a["languages"].items())) or "none recognised"),
           "- Build files: " + (", ".join(f"`{b}`" for b in a["build_files"]) or "none found"),
           "- Declared dependencies: " + (", ".join(a["dependencies"]) or "none found"),
           "", "## What the project is", ""]
    cls = a["classification"]
    if cls["roles"]:
        for role in cls["roles"]:
            out.append(f"- **{role['label']}** - {role['status']} (score {role['score']})")
            out += _evidence_lines(role["evidence"])
    else:
        out.append("- **Undetermined.** No category reached the evidence threshold.")
    for weak in cls["weak_indicators"]:
        out.append(f"- Not confirmed: {weak['label']} (score {weak['score']}, below threshold)")
        out += _evidence_lines(weak["evidence"])
    out += ["", cls["note"], "", "Entry points:"]
    out += [f"- `{e['file']}` ({e['kind']}) {e['name']} {e['target']}".rstrip()
            for e in a["entry_points"]] or ["- none found"]

    q = a["questions"]
    out += ["", "## 1. What asset are we protecting?", ""]
    for asset in q["assets"]:
        out.append(f"- {asset['asset']} - **{asset['status']}**")
        out += _evidence_lines(asset["evidence"])
    if not q["assets"]:
        out.append("- Not determined from the available evidence.")
    out += ["", "## 2. Who are we protecting it from?", ""]
    for adv in q["adversaries"]:
        out.append(f"- {adv['adversary']} (inferred because {adv['basis']})")
    if not q["adversaries"]:
        out.append("- Not determined: no asset was identified.")
    out += ["", "## 3. Where in the code do the measures belong?", ""]
    for point in q["integration_points"]:
        where = cite(point) + (f" `{point['function']}()`" if point["function"] else "")
        out.append(f"- {where}: {point['measure']} - {point['automation']}")
        out += [f"  - note: {note}" for note in point["notes"]]
    if not q["integration_points"]:
        out.append("- No integration point identified.")
    out += ["", "## Missing information", ""]
    out += [f"- {item}" for item in q["missing_information"]] or ["- none"]
    out += ["", "## Other observations", ""]
    labels = {"weak_hash": "MD5/SHA-1 use (may be non-security use; undetermined)",
              "unsafe_deserialization": "pickle deserialization",
              "tls_verification_disabled": "TLS verification disabled",
              "crypto_usage": "existing cryptography-related imports"}
    seen_any = False
    for kind, label in labels.items():
        if a["signals"].get(kind):
            seen_any = True
            out.append(f"- {label}")
            out += _evidence_lines(a["signals"][kind], limit=5)
    if not seen_any:
        out.append("- none")
    auto = a["automated_integration"]
    out += ["", "## Automated integration", "",
            f"- {'Available' if auto['available'] else 'Unavailable'}: {auto['reason']}."]
    if a["unparsed_files"]:
        out += ["", "Unparsed files: " + ", ".join(f"`{u}`" for u in a["unparsed_files"])]
    return "\n".join(out) + "\n"
