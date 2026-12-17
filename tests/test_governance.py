import datetime as dt
import json
import logging
from dataclasses import asdict, replace

import pytest

import app_logging
from compare import (attach_changes, change_rows, compare, find_baseline, load_baseline, resolve_baseline,
                     write_changes)
from policy_core import analyze, export_bundle
from provenance import CollectionLog, build_provenance
from test_policy_core import rule
from waivers import MAX_TERM_DAYS, Waiver, WaiverRegister, waiver_for

TODAY = dt.date(2026, 11, 5)


def days(n):
    return (TODAY + dt.timedelta(days=n)).isoformat()


def broad_result(**kwargs):
    return analyze([rule("open-any", 1, source=["any"], destination=["any"], application=["any"], **kwargs),
                    rule("narrow", 2, source=["10.0.0.5"])], source="PAN-OS: fw | vsys1/local | running configuration")


# ----- waivers -----
@pytest.mark.parametrize("change,message", [
    (dict(justification="short"), "justification"), (dict(owner=""), "owner"),
    (dict(rule="", code="", item_id=""), "must target"), (dict(rule="*", code=""), "every rule"),
    (dict(expires="next week"), "YYYY-MM-DD"), (dict(expires=days(MAX_TERM_DAYS + 10)), "at most"),
    (dict(owner="a\x00b"), "control characters")])
def test_waiver_validation(change, message):
    values = dict(justification="Documented business need", owner="net", expires=days(30), rule="r1",
                  created=TODAY.isoformat())
    values.update(change)
    with pytest.raises(ValueError, match=message):
        Waiver(**values).validate(TODAY)


def test_waiver_status_lifecycle():
    waiver = Waiver(justification="Documented business need", owner="net", expires=days(10), rule="r1")
    assert waiver.status(TODAY) == "active" and waiver.days_left(TODAY) == 10
    assert waiver.status(TODAY + dt.timedelta(days=11)) == "expired"
    waiver.revoked = TODAY.isoformat()
    assert waiver.status(TODAY) == "revoked"


def test_apply_marks_items_excludes_thresholds_and_adjusts_score():
    result = broad_result()
    target = next(i for i in result.hygiene.items if i.code == "SEC001")
    register = WaiverRegister()
    register.add(waiver_for(target, "hygiene", TODAY, justification="Legacy partner feed", owner="net", expires=days(30)))
    register.add(Waiver(justification="Broad allow accepted for the pilot", owner="net", expires=days(30),
                        rule="open-*", code="broad allow"))
    summary = register.apply(result, today=TODAY)
    assert target.waiver and summary["waived_hygiene"] == 1 and summary["waived_findings"] == 1
    assert [f.category for f in result.findings if f.waiver] == ["Broad allow"]
    assert summary["adjusted_scores"]["overall"] >= result.hygiene.scores["overall"]
    assert result.metadata["hygiene_score_adjusted"] == summary["adjusted_scores"]["overall"]
    assert len(summary["waivers"]) == 2 and all(w["matched"] == 1 for w in summary["waivers"])


def test_expired_and_revoked_waivers_stop_applying():
    result = broad_result()
    register = WaiverRegister()
    expired = register.add(Waiver(justification="Expired acceptance on file", owner="net", expires=days(5),
                                  rule="open-any", code="SEC00*", created=days(-30)))
    register.apply(result, today=TODAY + dt.timedelta(days=6))
    assert not any(i.waiver for i in result.hygiene.items)
    assert any(f"Waiver {expired.id} expired" in w for w in result.warnings)
    register.apply(result, today=TODAY + dt.timedelta(days=6))
    assert sum(f"Waiver {expired.id} expired" in w for w in result.warnings) == 1
    revoked = register.add(Waiver(justification="Revoked acceptance on file", owner="net", expires=days(60),
                                  rule="open-any", code="SEC00*"))
    register.revoke(revoked.id, "auditor")
    register.apply(result, today=TODAY + dt.timedelta(days=6))
    assert not any(i.waiver for i in result.hygiene.items) and register.get(revoked.id).revoked_by == "auditor"
    assert register.counts(TODAY + dt.timedelta(days=6)) == {"active": 0, "expired": 1, "revoked": 1}


def test_scope_and_source_restrictions():
    result = broad_result()
    register = WaiverRegister()
    register.add(Waiver(justification="Only for another firewall", owner="net", expires=days(30), rule="open-any",
                        code="SEC*", source="other-fw"))
    register.add(Waiver(justification="Only for another scope", owner="net", expires=days(30), rule="open-any",
                        code="SEC*", scope="vsys9/*"))
    register.apply(result, today=TODAY)
    assert not any(i.waiver for i in result.hygiene.items)


def test_register_persistence_and_corruption(tmp_path):
    path = tmp_path / "waivers.json"
    register = WaiverRegister(path)
    waiver = register.add(Waiver(justification="Documented business need", owner="net", expires=days(30), rule="r1"))
    register.save()
    loaded = WaiverRegister(path).load()
    assert loaded.get(waiver.id).owner == "net" and json.loads(path.read_text())["schema_version"] == 1
    data = json.loads(path.read_text())
    data["waivers"][0]["future_field"] = 1
    path.write_text(json.dumps(data))
    assert "unknown fields" in WaiverRegister(path).load().warnings[0]
    path.write_text("{broken")
    with pytest.raises(ValueError, match="not valid JSON"):
        WaiverRegister(path).load()
    data["waivers"].append(dict(data["waivers"][0]))
    path.write_text(json.dumps(data))
    with pytest.raises(ValueError, match="duplicate"):
        WaiverRegister(path).load()


# ----- drift -----
def test_compare_classifies_every_change(tmp_path):
    base_rules = [rule("keep", 1, uuid="u1"), rule("edit", 2, uuid="u2", source=["10.0.0.2"]),
                  rule("drop", 3, uuid="u3", source=["10.0.0.3"]), rule("old-name", 4, uuid="u4", source=["10.0.0.4"]),
                  rule("move", 5, uuid="u5", source=["10.0.0.5"])]
    baseline = export_bundle(analyze(base_rules, source="S"), tmp_path)
    current_rules = [rule("keep", 1, uuid="u1"), rule("edit", 2, uuid="u2", source=["10.0.0.9"], tags=["owner:x"]),
                     rule("new-name", 4, uuid="u4", source=["10.0.0.4"]), rule("move", 7, uuid="u5", source=["10.0.0.5"]),
                     rule("added", 8, uuid="u8", source=["any"], destination=["any"], application=["any"])]
    current = analyze(current_rules, source="S")
    changes = compare(load_baseline(baseline), current)
    kinds = {(c["change"], c["rule"]) for c in changes["rules"]}
    assert kinds == {("added", "added"), ("removed", "drop"), ("renamed", "new-name"), ("modified", "edit"), ("moved", "move")}
    edit = next(c for c in changes["rules"] if c["rule"] == "edit")
    assert {f["field"] for f in edit["fields"]} == {"source", "tags"}
    assert changes["summary"]["findings_new"] > 0 and not changes["identical_snapshot"]
    rows = change_rows(changes)
    assert {r["kind"] for r in rows} >= {"rule", "finding"}
    write_changes(changes, tmp_path)
    assert (tmp_path / "changes.csv").read_text(encoding="utf-8-sig").startswith("kind,change")


def test_identical_rerun_and_schema2_baseline(tmp_path):
    result = analyze([rule()], source="S")
    folder = export_bundle(result, tmp_path)
    payload = json.loads((folder / "analysis.json").read_text())
    payload["metadata"]["schema_version"] = 2
    for finding in payload["findings"]:
        finding.pop("waiver")
    (folder / "analysis.json").write_text(json.dumps(payload))
    changes = compare(load_baseline(folder), analyze([rule()], source="S"))
    assert changes["identical_snapshot"] and changes["summary"]["total_rule_changes"] == 0
    assert changes["summary"]["findings_new"] == changes["summary"]["findings_resolved"] == 0


def test_find_and_resolve_baselines(tmp_path):
    older = export_bundle(analyze([rule()], source="S"), tmp_path)
    newer = export_bundle(analyze([rule("r2", 2)], source="S"), tmp_path)
    export_bundle(analyze([rule()], source="OTHER"), tmp_path)
    assert find_baseline(tmp_path, "S") == newer
    assert resolve_baseline("auto", "S", tmp_path) == newer
    assert resolve_baseline(str(older / "analysis.json"), "S") == older
    assert resolve_baseline(str(tmp_path), "S") == newer
    assert find_baseline(tmp_path, "missing") is None
    with pytest.raises(ValueError):
        resolve_baseline(str(tmp_path / "nope"), "S")
    with pytest.raises(ValueError):
        load_baseline(tmp_path)


def test_attach_changes_warns_on_source_mismatch(tmp_path):
    folder = export_bundle(analyze([rule()], source="A"), tmp_path)
    result = analyze([rule()], source="B")
    assert attach_changes(result, str(folder))["source_mismatch"]
    assert any("Baseline source differs" in w for w in result.warnings)
    assert attach_changes(analyze([rule()], source="Z"), output_dir=tmp_path) is None


# ----- provenance and logging -----
def test_provenance_scopes_and_identity():
    log = CollectionLog()
    log.scope = "vsys1"
    log.record("api", "config show", "/config/x", log.start(), 10)
    log.scope = "vsys2"
    log.record("api", "config show", "/config/y", log.start(), 20, "error", "denied")

    class Reader:
        transport, endpoint, collection = "api", "https://fw/api/", log
    everything = build_provenance(Reader())
    assert everything["operations"] == 2 and everything["operations_failed"] == 1 and everything["read_only"]
    assert build_provenance(Reader(), scope="vsys1")["operations"] == 1
    assert everything["operator"] and everything["tool_version"]


def test_log_redaction(tmp_path):
    path = tmp_path / "app.log"
    logger = app_logging.configure(path)
    app_logging.register_secret("Sup3rSecretKey")
    logger.getChild("test").info("using key Sup3rSecretKey for fw")
    try:
        raise RuntimeError("bad key Sup3rSecretKey")
    except RuntimeError:
        logger.getChild("test").exception("failure")
    for handler in logger.handlers:
        handler.flush()
    text = path.read_text(encoding="utf-8")
    assert "Sup3rSecretKey" not in text and text.count("[redacted]") >= 2
    app_logging.configure(None)
    assert isinstance(logging.getLogger(app_logging.LOGGER_NAME).handlers[0], logging.NullHandler)
