"""Drift, escalation and integrity-gated baseline behavior in 6.x."""
import json
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

import compare
from bundle_loader import load_result
from estate import EstateResult, ScopeResult, export_estate
from integrity import sha256_file, verify_report
from objects import AddressObject, ObjectNamespace, ObjectStore
from policy_core import analyze, export_bundle
from test_policy_core import rule


def _write(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")


def _read(path):
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture
def estate(tmp_path):
    scopes = [ScopeResult(name, ["local"], analyze([rule(scope=name)], source=name)) for name in ("East", "West")]
    return export_estate(EstateResult("lab", {}, "config", scopes), tmp_path)


def test_verify_full_estate_once_for_all_scopes_and_path_formats(tmp_path, estate, monkeypatch):
    calls = []

    def check(path):
        calls.append(path)
        return verify_report(path)

    monkeypatch.setattr(compare, "verify_report", check)
    cache = {}
    assert compare.verified_baseline(estate, "East", tmp_path, cache) == estate / "01_East"
    assert compare.verified_baseline("auto", "West", tmp_path, cache) == estate / "02_West"
    assert compare.verified_baseline(estate / "01_East" / "analysis.json", "East", tmp_path, cache) == estate / "01_East"
    assert calls == [estate]
    with pytest.raises(ValueError, match="matching baseline"):
        compare.verified_baseline(estate / "01_East", "West", tmp_path, cache)


def test_rewritten_child_manifest_is_detected_even_if_another_scope_is_selected(estate, tmp_path):
    child = estate / "01_East"
    (child / "rules.csv").write_text("modified", encoding="utf-8")
    manifest = _read(child / "manifest.json")
    manifest["rules.csv"] = sha256_file(child / "rules.csv")
    _write(child / "manifest.json", manifest)
    assert verify_report(child).ok
    for spec, source in (("auto", "East"), (child, "East"), (estate, "West")):
        with pytest.raises(ValueError, match="integrity check failed"):
            compare.verified_baseline(spec, source, tmp_path, {})


def test_legacy_comparison_does_not_require_a_manifest_but_ci_does(tmp_path):
    folder = export_bundle(analyze([rule()], source="S"), tmp_path)
    (folder / "manifest.json").unlink()
    data = _read(folder / "analysis.json")
    data["rules"][0].pop("uuid")
    data["rules"][0].pop("incomplete_fields")
    _write(folder / "analysis.json", data)
    assert not compare.attach_changes(analyze([rule()], source="S"), folder)["rules"]
    with pytest.raises(ValueError, match="integrity check failed"):
        compare.verified_baseline(folder, "S", tmp_path, {})
    with pytest.raises(ValueError, match="Baseline not found"):
        compare.resolve_baseline(folder / "unrelated.csv", "S")
    with pytest.raises(ValueError, match="analysis.json"):
        compare.resolve_baseline(folder / "findings.csv", "S")


def test_discovery_ignores_malformed_hints_and_compares_instants_in_utc(tmp_path):
    for name, stamp in (("panos_a", "2026-03-10T01:00:00+04:00"), ("panos_b", "2026-03-09T23:00:00Z"),
                        ("panos_bad", "later"), ("panos_invalid", [])):
        folder = tmp_path / name
        folder.mkdir()
        _write(folder / "analysis.json", {"metadata": {"source": "S", "generated_at": stamp}, "rules": []})
        _write(folder / "hygiene_summary.json", {"source": {}, "generated_at": 42})
    assert compare.find_baseline(tmp_path, "S") == tmp_path / "panos_b"
    assert compare.resolve_baseline(tmp_path, "S") == tmp_path / "panos_b"


def test_scanning_does_not_follow_untrusted_estate_links(tmp_path, estate, monkeypatch):
    original = Path.lstat

    def describe(path):
        if path == estate:
            return SimpleNamespace(st_mode=original(path).st_mode, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
        assert estate not in path.parents
        return original(path)

    monkeypatch.setattr(Path, "lstat", describe)
    assert compare.find_baseline(tmp_path, "East") is None
    with pytest.raises(ValueError, match="reparse"):
        compare.resolve_baseline(estate, "East")


@pytest.mark.parametrize("file,change", [
    ("analysis.json", {"rules": [None]}),
    ("analysis.json", {"rules": [{"name": "r", "scope": [], "position": 1}]}),
    ("analysis.json", {"rules": [{"name": "r", "source": [{}], "position": 1}]}),
    ("analysis.json", {"findings": [{"id": [], "severity": "High"}]}),
    ("analysis.json", {"findings": [{"id": "x", "severity": "High"}] * 2}),
    ("hygiene.json", {"scores": {"overall": "unknown"}}),
    ("hygiene.json", {"items": [None]}),
])
def test_invalid_baseline_records_produce_validation_errors(tmp_path, file, change):
    _write(tmp_path / "analysis.json", {"metadata": {"source": "S"}, "rules": []})
    _write(tmp_path / "hygiene.json", {"items": [], "scores": {}})
    _write(tmp_path / file, {**_read(tmp_path / file), **change})
    with pytest.raises(ValueError):
        compare.load_baseline(tmp_path)


def test_changes_in_uuid_and_incomplete_qualifiers_are_visible(tmp_path):
    old = export_bundle(analyze([rule(uuid="one")]), tmp_path)
    new = analyze([rule(uuid="two", incomplete_fields=["Type"])])
    changes = compare.attach_changes(new, old)
    assert changes["summary"]["rules_modified"] == 1
    assert [f["field"] for f in changes["rules"][0]["fields"]] == ["uuid", "incomplete_fields"]
    assert changes["summary"]["object_inventory_changed"] is None


def test_duplicate_uuids_do_not_invent_rename_and_cross_scope_uuids_remain_distinct(tmp_path):
    def build(prefix):
        return analyze([rule(prefix + "1", 1, uuid="u"), rule(prefix + "2", 2, uuid="u"),
                        rule(prefix + "3", 1, scope="vsys2", uuid="u")])

    changes = compare.attach_changes(build("now"), export_bundle(build("was"), tmp_path))
    assert changes["summary"]["rules_added"] == changes["summary"]["rules_removed"] == 2
    assert [c["rule"] for c in changes["rules"] if c["change"] == "renamed"] == ["now3"]


def test_unresolved_inventory_drift_breaks_equality_without_claiming_an_access_change(tmp_path):
    def build(fqdn):
        store = ObjectStore()
        ns = ObjectNamespace("vsys1")
        ns.addresses["external"] = AddressObject("external", "fqdn", fqdn)
        store.add(ns)
        return analyze([rule(source=["external"])], objects=store)

    baseline = export_bundle(build("a.example.test"), tmp_path)
    delta = compare.attach_changes(build("b.example.test"), baseline)
    assert delta["baseline"]["objects_sha256"] != delta["current"]["objects_sha256"]
    assert delta["summary"]["object_inventory_changed"] is True
    assert delta["summary"]["resolution_compared"] and not delta["identical_snapshot"]
    assert not delta["rules"] and not delta["summary"]["rules_with_resolution_changes"]
    assert compare.attach_changes(build("a.example.test"), baseline)["identical_snapshot"]


def test_escalation_and_waiver_changes_are_separate_from_new_issue_ids(tmp_path):
    old = analyze([rule(source=["any"])])
    waived = next(item for item in old.hygiene.items if item.code == "SEC001")
    waived.waiver = "W-before"
    baseline = export_bundle(old, tmp_path)
    now = analyze([rule(source=["any"], destination=["any"], application=["any"])])
    broad = next(f for f in now.findings if f.category == "Broad allow")
    changes = compare.attach_changes(now, baseline)
    assert changes["summary"]["escalations"] == 2
    by_id = {row["id"]: row for row in changes["escalations"]}
    assert by_id[broad.id]["prior_severity"] == "Medium" and by_id[broad.id]["severity"] == "High"
    assert by_id[waived.id]["prior_waiver"] == "W-before" and by_id[waived.id]["kind"] == "hygiene"
    assert not set(by_id).intersection(row["id"] for group in ("findings", "hygiene") for row in changes[group])
    rows = compare.change_rows(changes)
    assert {row["id"] for row in rows if row["change"] == "escalated"} == set(by_id)
    assert load_result(export_bundle(now, tmp_path)).changes == changes
    broad.waiver = "W-new"
    next(i for i in now.hygiene.items if i.id == waived.id).waiver = "W-renewed"
    assert not compare.attach_changes(now, baseline)["escalations"]
