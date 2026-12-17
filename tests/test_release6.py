import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

import policy_cli
from bundle_loader import load_report, load_result
from compare import attach_changes
from config_reader import ConfigXMLReader
from estate import analyze_estate, export_estate
from objects import AddressObject, ObjectNamespace, ObjectStore, ServiceObject
from policy_core import analyze, export_bundle
from policy_trace import load_suite, run_suite
from resolution_snapshot import load_snapshot
from test_policy_core import rule, write_csv

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "tests/fixtures/firewall_config.xml"
SUITE = ROOT / "examples/flows.json"


def cli(capsys, *args):
    code = policy_cli.main([str(arg) for arg in args])
    output = capsys.readouterr()
    return code, json.loads(output.out or "{}"), output.err


def test_flow_ci_replay_and_digest(tmp_path, capsys):
    junit = tmp_path / "suite.xml"
    code, data, err = cli(capsys, "--config-xml", CONFIG, "--flow-tests", SUITE, "--junit", junit,
                          "--output", tmp_path, "--no-waivers")
    assert code == 0, (err, data)
    assert data["flow_tests"]["pass"] == 3
    assert ET.parse(junit).getroot().get("tests") == "17"
    folder = Path(data["output"])
    args = ("--verify-report", folder, "--flow-tests", SUITE, "--junit", junit)
    code, saved, err = cli(capsys, *args, "--manifest-sha256", data["manifest_sha256"])
    assert code == 0 and saved["flow_tests"] == data["flow_tests"], (saved, err)
    assert ET.parse(junit).getroot().get("tests") == "3"
    code, bad, _ = cli(capsys, *args, "--manifest-sha256", "a" * 64)
    assert code == 1 and bad["status"] == "invalid" and "flow_tests" not in bad
    (folder / "01_vsys1" / "resolution.json").write_text("{}")
    code, bad, _ = cli(capsys, *args)
    assert code == 1 and "flow_tests" not in bad


def test_flow_fail_uncertain_and_unavailable(tmp_path, capsys):
    cases = json.loads(SUITE.read_text())
    first = cases["cases"][0]
    first["expect_action"] = "deny"
    last = cases["cases"][1]
    last["flow"].update(first["flow"], application="web-browsing")
    modified = tmp_path / "cases.json"
    modified.write_text(json.dumps(cases))
    junit = tmp_path / "suite.xml"
    args = ("--config-xml", CONFIG, "--flow-tests", modified, "--output", tmp_path, "--no-waivers", "--junit", junit)
    code, result, _ = cli(capsys, *args)
    assert code == 2
    assert [c["status"] for c in result["flow_tests"]["cases"]] == ["fail", "uncertain", "pass"]
    assert ET.parse(junit).getroot()[-1].get("failures") == "2"
    code, result, _ = cli(capsys, *args, "--scopes", "vsys1")
    assert code == 1 and result["flow_tests"]["error"] == 1
    assert ET.parse(junit).getroot().get("errors") == "1"
    modified.write_text("{}")
    assert cli(capsys, *args)[0] == 1


def test_referenced_sets_only_and_idempotent_export(tmp_path):
    estate = analyze_estate(ConfigXMLReader(CONFIG), "lab")
    folder = export_estate(estate, tmp_path)
    saved = load_report(folder)
    assert all(c.status == "pass" for c in run_suite([s.result for s in saved.successful], load_suite(SUITE)))
    second = export_estate(saved, tmp_path)
    for index, scope in enumerate(estate.successful, 1):
        name = f"{index:02d}_{scope.scope}"
        raw = (folder / name / "resolution.json").read_text(encoding="utf-8")
        assert "updates.example.com" not in raw and "loop-a" not in raw and "phash" not in raw
        assert json.loads(raw) == json.loads((second / name / "resolution.json").read_text(encoding="utf-8"))
        assert list(json.loads(raw)["scopes"]) == [scope.scope]
        reopened = saved.successful[index-1].result
        assert attach_changes(reopened, folder / name)["identical_snapshot"]
        assert (folder / name / "review_queue.csv").is_file()
        assert 'id="review"' in (folder / name / "report.html").read_text(encoding="utf-8")


def test_changed_object_detected_when_rule_unchanged(tmp_path):
    def build(ip, ports, apps):
        store = ObjectStore()
        ns = ObjectNamespace("vsys1")
        ns.addresses["dev"] = AddressObject("dev", "ip-netmask", ip)
        ns.services["web"] = ServiceObject("web", "tcp", ports)
        ns.application_groups["apps"] = apps
        store.add(ns)
        return analyze([rule(source=["dev"], destination=["::1"], service=["web"], application=["apps"])], objects=store)
    base = export_bundle(build("::/0", "443", ["ssl"]), tmp_path)
    assert load_result(base).resolver("vsys1").describe("source", "dev") == "::/0"
    changed = build("::1", "443,8443", ["ssl", "dns"])
    diff = attach_changes(changed, base)
    assert diff["summary"]["rules_with_resolution_changes"] == 1 and not diff["identical_snapshot"]
    assert [f["field"] for f in diff["rules"][0]["fields"]] == [
        "resolved source · dev", "resolved application · apps", "resolved service · web"]
    assert diff["rules"][0]["fields"][0]["before"] == "::/0"
    assert not attach_changes(changed, export_bundle(changed, tmp_path))["rules"]


@pytest.mark.parametrize("payload", [{}, {"version": True}, {"version": 1, "scopes": []},
    {"version": 1, "scopes": {"s": {"source": {"x": {"exact": True, "values": [[4, "::", "::1"]]}}}}}])
def test_malformed_snapshot_rejected(payload):
    with pytest.raises(ValueError, match="resolution"):
        load_snapshot(payload)


def test_new_issues_gate_needs_verified_comparable_baseline(tmp_path, capsys):
    policy = write_csv(tmp_path / "p.csv", [rule().to_row()])
    args = ("--csv", policy, "--output", tmp_path, "--no-waivers")
    gate = ("--fail-on-new", "Medium", "--baseline", "auto")
    assert cli(capsys, *args, *gate)[0] == 1

    assert cli(capsys, *args)[0] == 0
    assert cli(capsys, *args, *gate)[0] == 0
    write_csv(policy, [rule(source=["any"], destination=["any"], application=["any"], service=["any"]).to_row()])
    code, data, err = cli(capsys, *args, *gate)
    assert code == 2 and data["new_threshold_exceeded"] and data["new_issue_ids"], err
    (Path(data["output"]) / "rules.csv").write_text("changed")
    assert cli(capsys, *args, *gate)[0] == 1


def test_gate_escalations_and_verified_estate_root(tmp_path, capsys):
    policy = write_csv(tmp_path / "test.csv", [rule(source=["any"]).to_row()])
    args = ("--csv", policy, "--output", tmp_path, "--no-waivers", "--no-hygiene")
    _, previous, _ = cli(capsys, *args)
    write_csv(policy, [rule(source=["any"], destination=["any"], application=["any"]).to_row()])
    code, data, err = cli(capsys, *args, "--baseline", previous["output"], "--fail-on-new", "High")
    assert code == 2 and data["changes"]["escalations"] == 1 and len(data["new_issue_ids"]) == 1, err
    args = ("--config-xml", CONFIG, "--output", tmp_path, "--no-waivers")
    _, report, _ = cli(capsys, *args)
    gate = ("--baseline", report["output"], "--fail-on-new", "High")
    assert cli(capsys, *args, *gate)[0] == 0
    (Path(report["output"]) / "index.html").write_text("changed")
    assert cli(capsys, *args, *gate)[0] == 1


def test_gate_and_output_validation(tmp_path, capsys):
    args = ("--config-xml", CONFIG, "--output", tmp_path, "--no-waivers")
    for options in (("--scopes", " ,"), ("--no-hygiene", "--fail-on-hygiene", "High"),
                    ("--min-health", "nan"), ("--min-health", "-1"), ("--min-health", "101"),
                    ("--fail-on-new", "High"), ("--log-file", CONFIG), ("--junit", CONFIG)):
        assert cli(capsys, *args, *options)[0] == 1
    _, report, _ = cli(capsys, *args)
    folder = Path(report["output"])
    args = ("--verify-report", folder, "--flow-tests", SUITE)
    for flag in ("--log-file", "--junit"):
        assert cli(capsys, *args, flag, folder / "index.html")[0] == 1
    assert cli(capsys, *args)[0] == 0
