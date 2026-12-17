import datetime as dt
import hashlib
import json
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from bundle_loader import load_report, load_result
from ci_formats import to_junit, to_sarif, write_junit, write_sarif
from config_reader import ConfigXMLReader
from estate import analyze_estate, export_estate
from policy_core import analyze, export_bundle
from report_html import Markup, compliance_matrix, esc, render_html_report, table
from test_policy_core import rule
from waivers import Waiver, WaiverRegister

FIXTURES = Path(__file__).parent / "fixtures"


def waived_result():
    result = analyze([rule("<b>open</b>", 1, source=["any"], destination=["any"], application=["any"], fromzone=["untrust"]),
                      rule("ok", 2, source=["10.0.0.9"])], source="PAN-OS: fw | vsys1/local | running configuration")
    register = WaiverRegister()
    register.add(Waiver(justification="Accepted for the migration window", owner="net",
                        expires=(dt.date.today() + dt.timedelta(days=30)).isoformat(), rule="<b>open</b>", code="SEC001"))
    register.apply(result)
    return result


def test_sarif_structure_fingerprints_and_suppressions(tmp_path):
    result = waived_result()
    sarif = to_sarif([result], "policy.csv")
    assert sarif["version"] == "2.1.0" and sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert all(res["ruleId"] in rule_ids for res in run["results"])
    assert all(run["tool"]["driver"]["rules"][res["ruleIndex"]]["id"] == res["ruleId"] for res in run["results"])
    assert all(res["partialFingerprints"]["panosItemId/v1"] for res in run["results"])
    suppressed = [res for res in run["results"] if res.get("suppressions")]
    assert len(suppressed) == 1 and "migration window" in suppressed[0]["suppressions"][0]["justification"]
    assert {res["level"] for res in run["results"]} <= {"error", "warning", "note"}
    assert run["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "policy.csv"
    path = write_sarif([result], tmp_path / "out.sarif")
    assert json.loads(path.read_text(encoding="utf-8"))["runs"][0]["properties"]["snapshotSha256"]


def test_junit_failures_and_skips(tmp_path):
    result = waived_result()
    suites = to_junit([result], "High")
    assert suites.get("tests") == "2"
    cases = suites.findall("./testsuite/testcase")
    failing = [c for c in cases if c.find("failure") is not None]
    assert len(failing) == 1 and "<b>open</b>" in failing[0].get("name")
    loose = to_junit([result], "Info")
    assert len([c for c in loose.findall("./testsuite/testcase") if c.find("failure") is not None]) == 2
    path = write_junit([result], tmp_path / "junit.xml")
    assert ET.parse(path).getroot().tag == "testsuites"


def test_html_report_sections_and_escaping(tmp_path):
    result = waived_result()
    page = render_html_report(result)
    assert "<b>open</b>" not in page and "&lt;b&gt;open&lt;/b&gt;" in page
    for anchor in ('id="findings"', 'id="hygiene"', 'id="compliance"', 'id="risk"', 'id="evidence"'):
        assert anchor in page
    assert "accepted · W-" in page and 'data-waived="1"' in page
    assert esc(Markup("<i>x</i>")) == "<i>x</i>" and esc("<i>x</i>") == "&lt;i&gt;x&lt;/i&gt;"
    assert "&lt;img" in table("t", ["A"], [("<img src=x onerror=alert(1)>", "<img")])


def test_compliance_matrix_rolls_up_controls():
    result = analyze([rule("in", 1, fromzone=["untrust"], tozone=["pci-zone"], source=["any"], profile_setting=None)])
    matrix = compliance_matrix(result.hygiene)
    controls = {(r["framework"], r["control"]) for r in matrix}
    assert ("PCI DSS v4.0", "1.3.1") in controls and all(r["rules"] == 1 for r in matrix)
    assert compliance_matrix(None) == []


def test_bundle_contents_manifest_and_pdf(tmp_path):
    from reporting import export_audit_bundle
    result = waived_result()
    folder = export_audit_bundle(result, tmp_path, pdf=True)
    names = {p.name for p in folder.iterdir()}
    assert {"executive_summary.pdf", "results.sarif", "provenance.json", "waivers_applied.json", "analysis.xlsx"} <= names
    assert (folder / "executive_summary.pdf").read_bytes().startswith(b"%PDF")
    manifest = json.loads((folder / "manifest.json").read_text())
    assert set(manifest) == names - {"manifest.json"}
    for name, digest in manifest.items():
        assert hashlib.sha256((folder / name).read_bytes()).hexdigest() == digest
    from openpyxl import load_workbook
    sheets = load_workbook(folder / "analysis.xlsx").sheetnames
    assert {"Compliance", "Accepted Risk"} <= set(sheets)


def test_pdf_only_bundle_lists_pdf_in_manifest(tmp_path):
    folder = export_bundle(analyze([rule()]), tmp_path, pdf=True)
    assert "executive_summary.pdf" in json.loads((folder / "manifest.json").read_text())


def test_reopen_single_bundle_round_trip(tmp_path):
    result = waived_result()
    folder = export_bundle(result, tmp_path)
    loaded = load_result(folder)
    assert [r.name for r in loaded.rules] == [r.name for r in result.rules]
    assert [f.id for f in loaded.findings] == [f.id for f in result.findings]
    assert loaded.hygiene.scores == result.hygiene.scores and loaded.hygiene.items[0].id == result.hygiene.items[0].id
    assert loaded.waivers["waived_hygiene"] == 1 and loaded.provenance["tool"]
    estate = load_report(folder / "report.html")
    assert len(estate.scopes) == 1 and estate.scopes[0].ok


def test_reopen_estate_export_and_estate_pdf(tmp_path):
    reader = ConfigXMLReader(FIXTURES / "panorama_config.xml")
    estate = analyze_estate(reader, "panorama-lab")
    folder = export_estate(estate, tmp_path, xlsx=True, pdf=True)
    assert (folder / "executive_summary.pdf").read_bytes().startswith(b"%PDF")
    assert json.loads((folder / "results.sarif").read_text(encoding="utf-8"))["runs"]
    assert json.loads((folder / "provenance.json").read_text(encoding="utf-8"))["evidence"]["sha256"] == reader.sha256
    reopened = load_report(folder)
    assert [s.scope for s in reopened.scopes] == ["shared", "Parent-DG", "Child-DG"]
    child = reopened.scopes[2].result
    assert [s.shadowed_rule for s in child.shadows] == ["child-allow-child-net"]
    assert reopened.provenance["evidence"]["file"] == "panorama_config.xml"
    with pytest.raises(ValueError, match="No audit bundle"):
        load_report(tmp_path / "missing")
