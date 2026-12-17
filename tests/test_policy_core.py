import csv
import hashlib
import json
import threading
from dataclasses import replace
from pathlib import Path

import pytest

from policy_core import (RuleLike, Analyzer, CSVReader, AnalysisCancelled, analyze,
                         covers_values, parse_hits, export_bundle, spreadsheet_safe)


def rule(name="r1", position=1, **kwargs):
    defaults = dict(name=name, position=position, action="allow", fromzone=["trust"], tozone=["untrust"],
                    source=["10.0.0.1"], destination=["192.0.2.1"], application=["ssl"],
                    service=["application-default"], source_user=["any"], url_category=["any"],
                    schedule=None, log_setting="audit", log_start=False, log_end=True,
                    profile_setting="strict", disabled=False, negate_source=False, negate_destination=False,
                    location="local", scope="vsys1")
    defaults.update(kwargs)
    return RuleLike(**defaults)


def write_csv(path, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    return path


@pytest.mark.parametrize("value,expected", [(None, None), ("", None), ("-", None), ("N/A", None),
                                         (0, 0), ("0", 0), ("12.0", 12), ("1,234", 1234)])
def test_counters(value, expected):
    assert parse_hits(value) == expected


@pytest.mark.parametrize("value", ["-1", "1.2", "1e4", "invalid"])
def test_invalid_counter(value):
    with pytest.raises(ValueError):
        parse_hits(value)


def test_unknown_is_never_unused():
    analyzer = Analyzer([rule(), rule("zero", 2, hits_total=0), rule("off", 3, hits_total=0, disabled=True)])
    assert [r.name for r in analyzer.unused_rules_zero_hits()] == ["zero"]
    assert analyzer.rules[0].to_row()["Rule Usage Hit Count"] is None


def test_cidr_and_ipv6_coverage():
    assert covers_values(["10.0.0.0/24"], ["10.0.0.12"], True)
    assert covers_values(["2001:db8::/32"], ["2001:db8:1::/64"], True)
    assert not covers_values(["10.0.0.0/24"], ["10.0.1.12"], True)
    assert not covers_values(["10.0.0.0/24"], ["2001:db8::1"], True)
    assert not covers_values(["group-a"], ["host-a"], True)


def test_first_matching_action_conflict_and_position_sort():
    analyzer = Analyzer([rule("later", 9), rule("deny-first", 2, action="deny", source=["10.0.0.0/24"])])
    shadows = analyzer.find_shadowed_rules()
    assert len(shadows) == 1
    assert shadows[0].shadowing_rule == "deny-first"
    assert any(f.category == "Action conflict" and f.severity == "High" for f in analyzer.findings())


@pytest.mark.parametrize("change", [dict(disabled=True), dict(negate_source=True),
    dict(negate_destination=True), dict(scope="vsys2"), dict(location="pre"),
    dict(incomplete_fields=["Schedule"]), dict(schedule="work-hours"), dict(source_device=["managed"]),
    dict(rule_type="intrazone")])
def test_coverage_respects_qualifiers(change):
    assert Analyzer([rule("earlier", 1, **change), rule("later", 2)]).find_shadowed_rules() == []


def test_cartesian_broadening_is_never_proposed():
    assert Analyzer([rule(), rule("r2", 2, source=["10.0.0.2"], destination=["192.0.2.2"])]).propose_merges() == []


def test_single_dimension_merge():
    proposals = Analyzer([rule(), rule("r2", 2, source=["10.0.0.2"])]).propose_merges()
    assert len(proposals) == 1
    assert proposals[0].sources_union == ["10.0.0.1", "10.0.0.2"]
    assert proposals[0].confidence == "High"


@pytest.mark.parametrize("action", ["deny", "drop", "reset-client", "reset-server", "reset-both", "allow"])
def test_any_intervening_behavior_blocks_confident_merge(action):
    rules = [rule(), rule("intervening", 2, action=action, source=["object-group"], log_setting="different"),
             rule("r3", 3, source=["10.0.0.2"])]
    proposal = next(p for p in Analyzer(rules).propose_merges() if p.source_rules == ["r1", "r3"])
    assert proposal.order_sensitive
    assert proposal.confidence == "Low"


def test_disabled_intervening_rule_does_not_block_merge():
    proposal = Analyzer([rule(), rule("off", 2, action="deny", disabled=True),
                         rule("r3", 3, source=["10.0.0.2"])]).propose_merges()[0]
    assert not proposal.order_sensitive


def test_application_default_not_combined_with_custom_services():
    assert not Analyzer([rule(), rule("r2", 2, service=["tcp-443"])]).propose_merges()


def test_no_duplicate_shadow_findings():
    analyzer = Analyzer([rule("first", 1), rule("second", 2), rule("third", 3)])
    assert len(analyzer.find_shadowed_rules()) == 2
    assert len([f for f in analyzer.findings() if f.category == "Duplicate rule"]) == 2


def test_cancel_analysis():
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(AnalysisCancelled):
        analyze([rule()], cancel=cancel)


def test_csv_round_trip(tmp_path):
    original = rule(tags=["prod", "owner"], negate_source=True, hits_total=0, first_hit="first", counter_since="reset")
    path = write_csv(tmp_path / "policies.csv", [original.to_row()])
    reader = CSVReader(path)
    imported = reader.fetch_rules()[0]
    assert imported.to_row() == original.to_row()
    assert reader.warnings == []


def test_csv_missing_usage_remains_unknown(tmp_path):
    row = rule().to_row()
    row.pop("Rule Usage Hit Count")
    assert CSVReader(write_csv(tmp_path / "p.csv", [row])).fetch_rules()[0].hits_total is None


def test_csv_incomplete_match_suppresses_conclusions(tmp_path):
    rows = [rule().to_row(), rule("r2", 2).to_row()]
    for row in rows:
        row.pop("Schedule")
    reader = CSVReader(write_csv(tmp_path / "p.csv", rows))
    result = analyze(reader.fetch_rules(), warnings=reader.warnings)
    assert not result.shadows and not result.merges
    assert result.warnings


def test_csv_normalizes_disabled_action(tmp_path):
    row = rule().to_row()
    row["Name"] = "[Disabled] r1"
    row["Action"] = "[Disabled] Allow"
    parsed = CSVReader(write_csv(tmp_path / "p.csv", [row])).fetch_rules()[0]
    assert parsed.name == "r1" and parsed.action == "allow" and parsed.disabled


@pytest.mark.parametrize("change", [{"Name": ""}, {"Action": "unknown"}, {"Position": "-2"},
    {"Rule Usage Hit Count": "bad"}, {"NegateSource": "maybe"}, {"Source Zone": ""}])
def test_csv_invalid_rows_fail_with_line_number(tmp_path, change):
    row = rule().to_row()
    row.update(change)
    with pytest.raises(ValueError, match="Row 2"):
        CSVReader(write_csv(tmp_path / "p.csv", [row])).fetch_rules()


def test_csv_rejects_duplicate_identity(tmp_path):
    with pytest.raises(ValueError, match="Duplicate rule name"):
        CSVReader(write_csv(tmp_path / "p.csv", [rule().to_row(), rule(position=2).to_row()])).fetch_rules()


def test_scope_identity_does_not_mix_counters():
    rules = [rule(), rule(scope="vsys2")]
    Analyzer(rules, {"r1": {"total": 50}})
    assert all(r.hits_total is None for r in rules)
    Analyzer(rules, {("vsys1", "local", "r1"): {"total": 0}})
    assert rules[0].hits_total == 0 and rules[1].hits_total is None


def test_fingerprint_stable_and_scope_sensitive():
    one, two = analyze([rule()]), analyze([rule()])
    assert one.metadata["snapshot_sha256"] == two.metadata["snapshot_sha256"]
    assert one.metadata["snapshot_sha256"] != analyze([rule(scope="vsys2")]).metadata["snapshot_sha256"]


@pytest.mark.parametrize("text", ["=1+1", "+SUM(A1)", "-2+3", "@SUM(A1)", "  =HYPERLINK(1)"])
def test_formula_injection_guard(text):
    assert spreadsheet_safe(text).startswith("'")


def test_bundle_preserves_unknown_and_escapes_html(tmp_path):
    result = analyze([rule(name='<script>alert(1)</script>', source=["any"])])
    output = export_bundle(result, tmp_path)
    payload = json.loads((output / "analysis.json").read_text())
    assert payload["rules"][0]["hits_total"] is None
    report = (output / "report.html").read_text(encoding="utf-8")
    assert '<script>alert(1)</script>' not in report
    assert '&lt;script&gt;' in report
    for filename, digest in json.loads((output / "manifest.json").read_text()).items():
        assert hashlib.sha256((output / filename).read_bytes()).hexdigest() == digest


def test_empty_analysis_and_export(tmp_path):
    result = analyze([])
    assert result.metadata["rule_count"] == 0
    assert (export_bundle(result, tmp_path) / "report.html").exists()
