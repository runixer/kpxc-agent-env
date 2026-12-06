import io
import json
import sys
from pathlib import Path

import pytest

pykeepass = pytest.importorskip("pykeepass")
from kpxc_agent_env import kdbx_apply  # noqa: E402

PW = "test-master"


@pytest.fixture
def db(tmp_path):
    kp = pykeepass.create_database(str(tmp_path / "src.kdbx"), password=PW)
    inet = kp.add_group(kp.root_group, "Интернет")
    work = kp.add_group(kp.root_group, "Работа")
    kp.add_group(work, "Сервера")
    a = kp.add_entry(inet, "github.com", "me", "pw-github-123", notes="recovery codes")
    b = kp.add_entry(inet, "https://old.example/", "me", "same")
    c = kp.add_entry(inet, "old.example", "me", "same", force_creation=True)
    d = kp.add_entry(work, "vpn", "corp", "vpn-secret")
    helper = kp.add_entry(kp.root_group, "kdbx-master", "", PW, url="https://kdbx-master.agent.local")
    kp.save()
    ids = {k: e.uuid.hex for k, e in dict(a=a, b=b, c=c, d=d, helper=helper).items()}
    return tmp_path, ids


def run(tmp_path, plan, out=True, monkeypatch=None):
    (tmp_path / "plan.json").write_text(json.dumps(plan))
    args = [str(tmp_path / "src.kdbx"), "--plan", str(tmp_path / "plan.json")]
    if out:
        args += ["--out", str(tmp_path / "new.kdbx")]
    monkeypatch.setattr(sys, "stdin", io.StringIO(PW + "\n"))
    return kdbx_apply.main(args)


def test_full_plan(db, monkeypatch, capsys):
    tmp, ids = db
    plan = {
        "delete": [ids["helper"]],
        "trash": [ids["b"]],
        "move_groups": [{"from": "Работа", "to_parent": "Архив"}],
        "move_entries": [{"uuid": ids["a"], "to": "Dev"}, {"uuid": ids["c"], "to": "Архив"}],
        "retitle": [{"uuid": ids["c"], "title": "old.example (legacy)"}],
        "set_url": [{"uuid": ids["a"], "url": "https://github.com"}],
        "remove_empty_groups": True,
    }
    assert run(tmp, plan, monkeypatch=monkeypatch) == 0
    kp = pykeepass.PyKeePass(str(tmp / "new.kdbx"), password=PW)
    paths = {kdbx_apply.gpath(e.group) + "/" + e.title for e in kp.entries}
    assert "Dev/github.com" in paths
    assert "Архив/Работа/vpn" in paths
    assert "Архив/old.example (legacy)" in paths
    assert not any(g.name == "Интернет" for g in kp.groups)  # emptied and removed
    assert any(kdbx_apply.gpath(g) == "Архив/Работа/Сервера" for g in kp.groups) is False  # empty sub removed
    gh = kp.find_entries(title="github.com", first=True)
    assert gh.url == "https://github.com" and gh.password == "pw-github-123" and gh.notes == "recovery codes"
    assert kp.find_entries(title="kdbx-master", first=True) is None
    assert "saved and re-verified" in capsys.readouterr().out
    # merge metadata: deletions recorded, moves timestamped
    root = kp.tree.getroot().find("Root")
    deleted = {d.find("UUID").text for d in root.find("DeletedObjects")}
    import base64, uuid
    assert base64.b64encode(uuid.UUID(hex=ids["helper"]).bytes).decode() in deleted
    lc = kp._decode_time(gh._element.find("Times/LocationChanged").text)
    ct = gh.ctime
    assert lc >= ct


def test_refuses_in_place(db, monkeypatch):
    tmp, _ = db
    (tmp / "plan.json").write_text("{}")
    monkeypatch.setattr(sys, "stdin", io.StringIO(PW + "\n"))
    with pytest.raises(SystemExit):
        kdbx_apply.main([str(tmp / "src.kdbx"), "--plan", str(tmp / "plan.json"),
                         "--out", str(tmp / "src.kdbx")])


def test_unplanned_loss_blocks_save(db, monkeypatch, capsys):
    tmp, ids = db
    # emptying a group via remove? no: simulate by deleting without listing -> verify must fail
    orig = kdbx_apply.apply

    def sneaky(kp, plan, log):
        orig(kp, plan, log)
        kp.delete_entry(kp.find_entries(title="vpn", first=True))

    monkeypatch.setattr(kdbx_apply, "apply", sneaky)
    assert run(tmp, {}, monkeypatch=monkeypatch) == 1
    assert not (tmp / "new.kdbx").exists()
    assert "VERIFY FAILED" in capsys.readouterr().out


def test_dry_run_writes_nothing(db, monkeypatch, capsys):
    tmp, ids = db
    assert run(tmp, {"trash": [ids["b"]]}, out=False, monkeypatch=monkeypatch) == 0
    assert not (tmp / "new.kdbx").exists()
    assert "dry run OK" in capsys.readouterr().out


def test_add_urls(db, monkeypatch, capsys):
    tmp, ids = db
    plan = {"add_urls": [
        {"uuid": ids["d"], "url": "http://192.168.40.12"},
        {"uuid": ids["d"], "url": "https://vpn.corp"},
        {"uuid": ids["d"], "url": "http://192.168.40.12"},  # duplicate: skipped
    ]}
    assert run(tmp, plan, monkeypatch=monkeypatch) == 0
    kp = pykeepass.PyKeePass(str(tmp / "new.kdbx"), password=PW)
    vpn = kp.find_entries(title="vpn", first=True)
    assert vpn.get_custom_property("KP2A_URL") == "http://192.168.40.12"
    assert vpn.get_custom_property("KP2A_URL_1") == "https://vpn.corp"
    assert kdbx_apply.extra_urls(vpn) == ["http://192.168.40.12", "https://vpn.corp"]
    assert vpn.password == "vpn-secret"
    out = capsys.readouterr().out
    assert "already has" in out and "saved and re-verified" in out


def test_other_custom_field_change_still_blocks(db, monkeypatch, capsys):
    tmp, ids = db
    kp = pykeepass.PyKeePass(str(tmp / "src.kdbx"), password=PW)
    before = kdbx_apply.fingerprint(kp.find_entries(title="vpn", first=True))
    e = kp.find_entries(title="vpn", first=True)
    e.set_custom_property("KP2A_URL", "http://x")
    assert kdbx_apply.fingerprint(e) == before
    e.set_custom_property("token", "s3cret")
    assert kdbx_apply.fingerprint(e) != before
