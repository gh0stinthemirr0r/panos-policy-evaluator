"""Offline checks for the complete audit inventory and safe report reopening."""
import hashlib
import json
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from bundle_loader import load_report
from compare import attach_changes
from estate import EstateResult, ScopeResult, export_estate
from integrity import sha256_file, verify_report
from policy_core import analyze, export_bundle
from test_policy_core import rule


def write_json(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture
def bundle(tmp_path):
    return export_bundle(analyze([rule()]), tmp_path)


@pytest.fixture
def estate(tmp_path):
    scopes = [ScopeResult("East", ["local"], analyze([rule(scope="East")])),
              ScopeResult("West", ["local"], error="unavailable")]
    return export_estate(EstateResult("offline-lab", {}, "config", scopes), tmp_path)


def test_verify_scope_file_path_and_reopen_with_changes(tmp_path, bundle):
    current = analyze([rule(action="deny")])
    attach_changes(current, bundle)
    folder = export_bundle(current, tmp_path)
    check = verify_report(folder / "report.html")
    assert check.status == "verified" and check.ok
    assert check.checked == len(list(folder.iterdir())) - 1
    assert check.manifest_sha256 == hashlib.sha256((folder / "manifest.json").read_bytes()).hexdigest()
    report = json.loads(json.dumps(check.to_dict()))
    assert report["summary"] == check.summary and report["issues"] == []
    assert load_report(folder).successful[0].result.changes == current.changes


def test_verify_estate_includes_every_manifest_and_scope_file(estate):
    check = verify_report(estate / "manifest.json")
    assert check.ok
    assert check.checked == sum(p.is_file() for p in estate.rglob("*")) - 1
    reopened = load_report(estate)
    assert len(reopened.successful) == 1 and reopened.scopes[1].error == "unavailable"


def test_verification_reports_all_differences_without_writing(bundle):
    existing = bundle / "report.html"
    original = sha256_file(existing)
    existing.write_text("modified", encoding="utf-8")
    (bundle / "rules.csv").unlink()
    (bundle / "extra.txt").touch()
    (bundle / "extras").mkdir()
    before = {p: p.stat().st_mtime_ns for p in bundle.iterdir()}
    check = verify_report(bundle)
    assert not check.ok and check.status == "invalid"
    assert {i.path: i.code for i in check.issues} == {
        "report.html": "modified", "rules.csv": "missing", "extra.txt": "unlisted", "extras/": "unlisted"}
    modified = next(i for i in check.issues if i.path == existing.name)
    assert modified.expected == original and modified.actual == sha256_file(existing)
    assert existing.name in str(modified)
    assert before == {p: p.stat().st_mtime_ns for p in bundle.iterdir()}


def test_estate_detects_changed_content_and_then_rewritten_child_manifest(estate):
    child = estate / "01_East"
    analysis = child / "analysis.json"
    analysis.write_text("{}", encoding="utf-8")
    check = verify_report(estate)
    assert [(i.code, i.path) for i in check.issues] == [("modified", "01_East/analysis.json")]
    manifest = child / "manifest.json"
    data = read_json(manifest)
    data[analysis.name] = sha256_file(analysis)
    write_json(manifest, data)
    assert verify_report(child).ok
    check = verify_report(estate)
    assert [(i.code, i.path) for i in check.issues] == [("modified", "01_East/manifest.json")]


@pytest.mark.parametrize("remove_file,remove_reference", [(True, True), (True, False), (False, True)])
def test_successful_scope_requires_a_manifest_in_the_root_inventory(estate, remove_file, remove_reference):
    name = "01_East/manifest.json"
    if remove_file:
        (estate / name).unlink()
    if remove_reference:
        manifest = estate / "manifest.json"
        data = read_json(manifest)
        del data[name]
        write_json(manifest, data)
    check = verify_report(estate)
    assert check.status == "invalid" and any(i.path == name for i in check.issues)


def test_legacy_report_without_manifest_can_still_open(bundle):
    (bundle / "manifest.json").unlink()
    check = verify_report(bundle)
    assert check.status == "unverified" and not check.ok
    assert check.checked == 0 and check.manifest_sha256 == ""
    assert load_report(bundle).successful[0].result.objects is None


def test_missing_root_does_not_hide_broken_nested_evidence(estate):
    (estate / "manifest.json").unlink()
    assert verify_report(estate).status == "unverified"
    (estate / "01_East" / "rules.csv").unlink()
    assert verify_report(estate).status == "invalid"


@pytest.mark.parametrize("text", ["null", "{}", "[1]", "{bad", '{"a":null}', '{"a":"short"}',
                                 '{"a":"first","a":"second"}', '{"a":NaN}'])
def test_invalid_inventory_is_never_treated_as_an_unsigned_legacy_bundle(tmp_path, text):
    (tmp_path / "analysis.json").write_text("{}", encoding="utf-8")
    (tmp_path / "manifest.json").write_text(text, encoding="utf-8")
    assert verify_report(tmp_path).status == "invalid"


@pytest.mark.parametrize("entry", ["../other", r"..\other", ".", "nested/path", "/absolute", "C:relative",
                                   r"\\server\folder", "x:stream", "aux.txt", "a.", "NUL", "a\x00b", "a "])
def test_reject_unsafe_manifest_paths_and_estate_folder_references(tmp_path, entry):
    folder = tmp_path / "report"
    folder.mkdir()
    write_json(folder / "analysis.json", {"rules": [], "metadata": {"source": "demo"}})
    write_json(folder / "manifest.json", {entry: "0" * 64})
    check = verify_report(folder)
    assert check.checked == 0 and any(i.code == "unsafe_path" for i in check.issues)
    summary = {"scopes": [{"scope": "A", "status": "ok", "folder": entry}]}
    write_json(tmp_path / "estate_summary.json", summary)
    assert verify_report(tmp_path).status == "invalid"
    with pytest.raises(ValueError, match="Unsafe scope folder"):
        load_report(tmp_path)


def test_reparse_points_rejected_before_reading_scope_or_nested_files(estate, monkeypatch):
    # Run without elevated symlink privileges on Windows.
    original = Path.lstat
    blocked = estate / "01_East"

    def describe(path):
        if path == blocked:
            return SimpleNamespace(st_mode=original(path).st_mode, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        assert blocked not in path.parents
        return original(path)

    monkeypatch.setattr(Path, "lstat", describe)
    assert verify_report(estate).status == "invalid"
    with pytest.raises(ValueError, match="reparse point"):
        load_report(estate)
    blocked = blocked / "analysis.json"
    assert verify_report(estate).status == "invalid"
    with pytest.raises(ValueError, match="reparse point"):
        load_report(estate)


def test_case_aliased_manifest_entries_and_scope_folders_are_rejected(estate):
    manifest = estate / "manifest.json"
    data = read_json(manifest)
    data["INDEX.HTML"] = data["index.html"]
    write_json(manifest, data)
    assert any(i.code == "duplicate" for i in verify_report(estate).issues)
    summary = estate / "estate_summary.json"
    data = read_json(summary)
    data["scopes"].append({"scope": "another", "status": "ok", "folder": "01_EAST"})
    write_json(summary, data)
    with pytest.raises(ValueError, match="Duplicate scope folder"):
        load_report(estate)


@pytest.mark.parametrize("name,content", [
    ("analysis.json", {"rules": [None], "metadata": {}}),
    ("analysis.json", {"rules": [], "metadata": {"source": []}}),
    ("analysis.json", {"rules": [], "metadata": {"source": "x"}, "warnings": "bad"}),
    ("analysis.json", {"rules": [], "metadata": {"source": "x"}, "findings": {}}),
    ("hygiene.json", {"items": [42]}),
    ("changes.json", {"summary": {}, "baseline": {}}),
    ("provenance.json", {"collection": [None]}),
    ("waivers_applied.json", [None]),
])
def test_malformed_reports_fail_with_validation_errors(bundle, name, content):
    write_json(bundle / name, content)
    with pytest.raises(ValueError):
        load_report(bundle)


def test_detect_invalid_rule_fields_and_duplicate_positions_in_saved_reports(bundle):
    path = bundle / "analysis.json"
    data = read_json(path)
    data["rules"][0]["source"] = "not a list"
    write_json(path, data)
    with pytest.raises(ValueError, match="source"):
        load_report(path)
    data["rules"][0]["source"] = ["any"]
    data["rules"].append({**data["rules"][0], "name": "new"})
    write_json(path, data)
    with pytest.raises(ValueError, match="unique"):
        load_report(path)


def test_invalid_directory_and_unrelated_manifest_do_not_verify(tmp_path):
    assert verify_report(tmp_path / "missing").status == "invalid"
    (tmp_path / "a.txt").touch()
    write_json(tmp_path / "manifest.json", {"a.txt": sha256_file(tmp_path / "a.txt")})
    assert verify_report(tmp_path).status == "invalid"
