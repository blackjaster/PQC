import json
import os
import sys
import zipfile

import pytest


def _fresh_import(module_name):
    """Force a real re-exec of module_name (and any submodules), so a test
    that changes sys.path doesn't silently get a module cached from an
    earlier test's sys.path location."""
    for name in list(sys.modules):
        if name == module_name or name.startswith(module_name + "."):
            del sys.modules[name]
    import importlib
    return importlib.import_module(module_name)

from aftq import AftqError, util
from aftq.analyzer import analyze
from aftq.applier import apply_plan, list_applied, revert_plan
from aftq.planner import build_plan
from aftq.sample import write_sample_project
from aftq import signing
from aftq.guard_template import GUARD_SOURCE, GUARD_FILENAME, TRUST_FILENAME


# --------------------------------------------------------------------------- #
# util
# --------------------------------------------------------------------------- #
def test_sha256_bytes_and_file(tmp_path):
    data = b"hello world"
    p = tmp_path / "f.bin"
    p.write_bytes(data)
    assert util.sha256_file(p) == util.sha256_bytes(data)


def test_safe_join_blocks_escape(tmp_path):
    util.safe_join(tmp_path, "a/b.txt")  # fine
    with pytest.raises(AftqError):
        util.safe_join(tmp_path, "../escape.txt")


def test_compute_plan_id_stable_and_sensitive():
    changes = [{"path": "a.py", "action": "create", "before_sha256": None, "after_content": "x = 1\n"}]
    id1 = util.compute_plan_id(changes)
    id2 = util.compute_plan_id(changes)
    assert id1 == id2
    changes[0]["after_content"] = "x = 2\n"
    assert util.compute_plan_id(changes) != id1


# --------------------------------------------------------------------------- #
# analyzer, against the bundled sample project
# --------------------------------------------------------------------------- #
@pytest.fixture
def demo_project(tmp_path):
    return write_sample_project(tmp_path / "demo")


def test_analyze_finds_wallet_and_update_sink(demo_project):
    result = analyze(demo_project)
    categories = {r["category"] for r in result["classification"]["roles"]}
    assert "wallet" in categories
    assert "cli" in categories
    sinks = result["update_sinks"]
    assert len(sinks) == 1
    sink = sinks[0]
    assert sink["function"] == "apply_update"
    assert sink["auto_integrable"] is True
    assert sink["archive_param"] == "archive_path"
    assert result["automated_integration"]["available"] is True


def test_analyze_is_read_only_and_reproducible(demo_project):
    before = sorted(p.read_bytes() for p in demo_project.rglob("*") if p.is_file())
    analyze(demo_project)
    after = sorted(p.read_bytes() for p in demo_project.rglob("*") if p.is_file())
    assert before == after


# --------------------------------------------------------------------------- #
# signing <-> guard_template interop (this is the actual security property)
# --------------------------------------------------------------------------- #
@pytest.fixture
def keypair(tmp_path):
    priv, pub = signing.generate_keypair(tmp_path / "keys", None)
    return priv, pub


def _install_guard(tmp_path, trust_entries):
    (tmp_path / GUARD_FILENAME).write_text(GUARD_SOURCE, encoding="utf-8")
    (tmp_path / TRUST_FILENAME).write_text(json.dumps({"keys": trust_entries}), encoding="utf-8")


def test_guard_accepts_valid_and_rejects_tampered_or_unknown(tmp_path, keypair, monkeypatch):
    priv, pub = keypair
    entry = signing.load_public_entry(pub)
    _install_guard(tmp_path, [entry])
    monkeypatch.syspath_prepend(str(tmp_path))
    guard = _fresh_import("aftq_update_guard")

    archive = tmp_path / "update.zip"
    archive.write_bytes(b"genuine update payload")
    key = signing.load_private_key(priv, None)
    signing.sign_archive(archive, key)

    # valid
    guard.verify_update_or_raise(str(archive))

    # tampered after signing
    archive.write_bytes(b"tampered payload")
    with pytest.raises(guard.UpdateVerificationError):
        guard.verify_update_or_raise(str(archive))

    # signed by an untrusted key
    archive.write_bytes(b"genuine update payload")
    priv2, _ = signing.generate_keypair(tmp_path / "keys2", None)
    key2 = signing.load_private_key(priv2, None)
    signing.sign_archive(archive, key2)
    with pytest.raises(guard.UpdateVerificationError):
        guard.verify_update_or_raise(str(archive))

    # no signature file at all
    archive2 = tmp_path / "unsigned.zip"
    archive2.write_bytes(b"data")
    with pytest.raises(guard.UpdateVerificationError):
        guard.verify_update_or_raise(str(archive2))


# --------------------------------------------------------------------------- #
# planner + applier, end to end against the sample project
# --------------------------------------------------------------------------- #
def test_plan_apply_patched_updater_enforces_signature(tmp_path, demo_project, keypair, monkeypatch):
    priv, pub = keypair
    entry = signing.load_public_entry(pub)

    analysis = analyze(demo_project)
    plan = build_plan(demo_project, analysis, [entry])
    assert len(plan["sinks_covered"]) == 1
    assert len(plan["sinks_skipped"]) == 0

    apply_plan(demo_project, plan)
    assert (demo_project / GUARD_FILENAME).exists()
    assert (demo_project / TRUST_FILENAME).exists()
    patched_src = (demo_project / "demo_wallet" / "updater.py").read_text()
    assert "verify_update_or_raise(archive_path)" in patched_src

    # exercise the ACTUAL patched function, imported fresh
    monkeypatch.syspath_prepend(str(demo_project))
    sys.modules.pop("aftq_update_guard", None)  # don't reuse another test's guard/trust-file location
    updater = _fresh_import("demo_wallet.updater")

    archive = tmp_path / "update.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("payload.txt", "hi")

    with pytest.raises(Exception):
        updater.apply_update(str(archive))  # unsigned -> must refuse

    key = signing.load_private_key(priv, None)
    signing.sign_archive(archive, key)
    updater.apply_update(str(archive))  # signed -> must succeed
    assert (demo_project / "demo_wallet" / "payload.txt").exists()


def test_apply_refuses_if_plan_id_tampered(demo_project, keypair):
    _, pub = keypair
    entry = signing.load_public_entry(pub)
    analysis = analyze(demo_project)
    plan = build_plan(demo_project, analysis, [entry])
    plan["plan_id"] = "0" * 16  # forge a mismatched id
    with pytest.raises(AftqError):
        apply_plan(demo_project, plan)


def test_apply_refuses_double_apply_and_revert_restores_bytes(demo_project, keypair):
    _, pub = keypair
    entry = signing.load_public_entry(pub)
    original = (demo_project / "demo_wallet" / "updater.py").read_bytes()

    analysis = analyze(demo_project)
    plan = build_plan(demo_project, analysis, [entry])
    apply_plan(demo_project, plan)

    with pytest.raises(AftqError):
        apply_plan(demo_project, plan)  # already applied

    assert list_applied(demo_project)[0]["plan_id"] == plan["plan_id"]

    revert_plan(demo_project, plan["plan_id"])
    assert (demo_project / "demo_wallet" / "updater.py").read_bytes() == original
    assert not (demo_project / GUARD_FILENAME).exists()
    assert list_applied(demo_project) == []


def test_build_plan_requires_a_trust_key(demo_project):
    analysis = analyze(demo_project)
    with pytest.raises(AftqError):
        build_plan(demo_project, analysis, [])


# --------------------------------------------------------------------------- #
# vault feature: all three device-limit modes, plus tamper resistance
# --------------------------------------------------------------------------- #
from aftq.vault import container as vault_container
from aftq.vault.identity import DeviceIdentity, OwnerIdentity


@pytest.fixture
def vault_owner():
    return OwnerIdentity.generate("test-owner")


def test_vault_named_mode_allows_authorized_and_blocks_others(tmp_path, vault_owner):
    folder = tmp_path / "secret"
    folder.mkdir()
    (folder / "a.txt").write_text("classified")

    dev_ok = DeviceIdentity.generate("ok")
    dev_bad = DeviceIdentity.generate("bad")

    vault_path = tmp_path / "v.aftq"
    vault_container.pack(folder, vault_path, vault_owner, limit_mode="named",
                         device_requests=[dev_ok.request_blob()])

    out_ok = tmp_path / "out_ok"
    vault_container.open_vault(vault_path, out_ok, device=dev_ok)
    assert (out_ok / "secret" / "a.txt").read_text() == "classified"

    with pytest.raises(AftqError):
        vault_container.open_vault(vault_path, tmp_path / "out_bad", device=dev_bad)

    with pytest.raises(AftqError):
        vault_container.authorize_device(vault_path, dev_bad.request_blob(), vault_owner)


def test_vault_count_mode_enforces_limit_and_wrong_owner(tmp_path, vault_owner):
    f = tmp_path / "data.bin"
    f.write_bytes(os.urandom(1000))
    vault_path = tmp_path / "v.aftq"
    vault_container.pack(f, vault_path, vault_owner, limit_mode="count", max_devices=1)

    d1 = DeviceIdentity.generate("d1")
    d2 = DeviceIdentity.generate("d2")
    vault_container.authorize_device(vault_path, d1.request_blob(), vault_owner)

    with pytest.raises(AftqError):
        vault_container.authorize_device(vault_path, d2.request_blob(), vault_owner)

    other_owner = OwnerIdentity.generate("someone-else")
    with pytest.raises(AftqError):
        vault_container.authorize_device(vault_path, d2.request_blob(), other_owner)

    out = tmp_path / "out.bin"
    vault_container.open_vault(vault_path, out, device=d1)
    assert out.read_bytes() == f.read_bytes()


def test_vault_unlimited_mode_many_opens_no_key_no_access(tmp_path, vault_owner):
    f = tmp_path / "data.bin"
    f.write_bytes(os.urandom(500))
    vault_path = tmp_path / "v.aftq"
    result = vault_container.pack(f, vault_path, vault_owner, limit_mode="unlimited")
    dist_key = result["distribution_key"]

    for i in range(3):
        out = tmp_path / f"out{i}.bin"
        vault_container.open_vault(vault_path, out, distribution_key=dist_key)
        assert out.read_bytes() == f.read_bytes()

    with pytest.raises(AftqError):
        vault_container.open_vault(vault_path, tmp_path / "out_nokey.bin", distribution_key=None)


def test_vault_rejects_forged_device_table_entry(tmp_path, vault_owner):
    f = tmp_path / "data.bin"
    f.write_bytes(os.urandom(500))
    vault_path = tmp_path / "v.aftq"
    legit = DeviceIdentity.generate("legit")
    vault_container.pack(f, vault_path, vault_owner, limit_mode="named",
                         device_requests=[legit.request_blob()])

    import struct
    raw = vault_path.read_bytes()
    magic_len = len(vault_container.MAGIC)
    (hlen,) = struct.unpack(">I", raw[magic_len:magic_len + 4])
    header = json.loads(raw[magic_len + 4: magic_len + 4 + hlen])

    mallory = DeviceIdentity.generate("mallory")
    forged = dict(header["devices"][0])
    forged["device_id"] = mallory.device_id
    header["devices"].append(forged)  # signature doesn't match this device_id's material

    new_blob = json.dumps(header, separators=(",", ":"), sort_keys=True).encode()
    tampered = raw[:magic_len] + struct.pack(">I", len(new_blob)) + new_blob + raw[magic_len + 4 + hlen:]
    tampered_path = tmp_path / "tampered.aftq"
    tampered_path.write_bytes(tampered)

    with pytest.raises(AftqError):
        vault_container.open_vault(tampered_path, tmp_path / "out.bin", device=mallory)
