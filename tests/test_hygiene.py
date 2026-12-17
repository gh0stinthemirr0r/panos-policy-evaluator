import datetime as dt
import json
import threading

import pytest

import hygiene
from hygiene import attach_trend, parse_timestamp, run_hygiene, validate_config
from policy_core import AnalysisCancelled, analyze, export_bundle
from test_policy_core import rule

NOW = dt.datetime(2026, 9, 14, tzinfo=dt.timezone.utc)


def days_ago(days):
    return (NOW - dt.timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")


def codes(report, rule_name=None):
    return {i.code for i in report.items if rule_name is None or i.rule == rule_name}


def clean(name="ALLOW-WEB", position=1, **kwargs):
    defaults = dict(tags=["owner:net"], description="Web access", created=days_ago(200), hits_total=500,
                    last_hit=days_ago(1))
    defaults.update(kwargs)
    return rule(name, position, **defaults)


def test_config_defaults_warnings_and_validation():
    config, warnings = validate_config({"usage": {"delete_days": 120, "bogus": 1}, "nope": {}})
    assert config["usage"]["delete_days"] == 120 and config["usage"]["disable_days"] == 45
    assert len(warnings) == 2
    with pytest.raises(ValueError, match="regular expression"):
        validate_config({"lint": {"name_regex": "("}})
    with pytest.raises(ValueError, match="true or false"):
        validate_config({"lint": {"enabled": "yes"}})
    with pytest.raises(ValueError, match="list of text"):
        validate_config({"lifecycle": {"temp_tag_patterns": "temp"}})


def test_config_file_round_trip(tmp_path):
    path = tmp_path / "hygiene.conf.json"
    config = hygiene.default_config()
    config["usage"]["warning_days"] = 7
    hygiene.save_config(path, config)
    loaded, warnings = hygiene.load_config(path)
    assert loaded["usage"]["warning_days"] == 7 and not warnings
    path.write_text("{bad", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        hygiene.load_config(path)


@pytest.mark.parametrize("value,expected", [("-", None), ("0", None), (None, None), ("", None),
    ("1700000000", dt.datetime(2023, 11, 14, 22, 13, 20, tzinfo=dt.timezone.utc)),
    ("2024-09-06 09:50:40", dt.datetime(2024, 9, 6, 9, 50, 40, tzinfo=dt.timezone.utc)),
    ("2025-01-02", dt.datetime(2025, 1, 2, tzinfo=dt.timezone.utc)), ("20", None)])
def test_parse_timestamp(value, expected):
    assert parse_timestamp(value) == expected


def test_clean_policy_scores_a():
    report = run_hygiene([clean()], now=NOW)
    assert report.items == []
    assert report.scores["overall"] == 100.0 and report.grade == "A"


def test_unknown_usage_is_never_cold():
    report = run_hygiene([clean(hits_total=None, last_hit=None)], now=NOW)
    assert not [i for i in report.items if i.analysis == "usage"]
    assert report.scores["usage"] is None and report.usage_coverage["unknown"] == 1


def test_usage_classification():
    rules = [clean("ALLOW-NEVER", 1, hits_total=0, last_hit=None, source=["10.0.0.1"]),
             clean("ALLOW-DEAD", 2, last_hit=days_ago(120), source=["10.0.0.2"]),
             clean("ALLOW-STALE", 3, last_hit=days_ago(50), source=["10.0.0.3"]),
             clean("ALLOW-LOW", 4, hits_total=3, source=["10.0.0.4"]),
             clean("ALLOW-NEW", 5, hits_total=0, last_hit=None, created=days_ago(2), source=["10.0.0.5"]),
             clean("ALLOW-KEEP", 6, hits_total=0, last_hit=None, tags=["owner:net", "permanent"], source=["10.0.0.6"])]
    report = run_hygiene(rules, now=NOW)
    assert codes(report, "ALLOW-NEVER") == {"USE001"}
    assert codes(report, "ALLOW-DEAD") == {"USE003"}
    assert codes(report, "ALLOW-STALE") == {"USE004"}
    assert codes(report, "ALLOW-LOW") == {"USE006"}
    assert not codes(report, "ALLOW-NEW") and not codes(report, "ALLOW-KEEP")
    assert report.usage_coverage["recent"] == 1 and report.usage_coverage["protected"] == 1


def test_short_counter_window_downgrades_confidence():
    report = run_hygiene([clean(hits_total=0, last_hit=None, counter_since=days_ago(3))], now=NOW)
    item = report.items[0]
    assert item.code == "USE001" and item.severity == "Medium" and item.confidence == "Low"


def test_lint_permissive_allow_and_exemptions():
    broad = clean("ALLOW-BROAD", 1, source=["any"], destination=["any"], application=["any"], service=["any"],
                  fromzone=["any"], tozone=["any"], profile_setting=None, log_end=False)
    exempt = clean("ALLOW-SVC", 2, service=["any"], tags=["owner:net", "any-service-approved"])
    deny = clean("DENY-ALL", 3, action="deny", source=["any"], destination=["any"], application=["any"], service=["any"])
    report = run_hygiene([broad, exempt, deny], now=NOW)
    assert {"SEC001", "SEC002", "SEC003", "SEC004", "SEC005", "SEC006", "LOG001"} <= codes(report, "ALLOW-BROAD")
    assert "SEC003" not in codes(report, "ALLOW-SVC")
    assert not {c for c in codes(report, "DENY-ALL") if c.startswith("SEC")}
    assert report.scores["security"] < 100


def test_lint_duplicates_contradictions_and_disabled():
    rules = [clean("RULE-A", 1), clean("RULE-B", 2), clean("RULE-C", 3, action="deny"), clean("RULE-D", 4, disabled=True)]
    report = run_hygiene(rules, now=NOW)
    assert "DUP001" in codes(report, "RULE-B") and "CON001" in codes(report, "RULE-C")
    assert codes(report, "RULE-D") == {"CFG001"}


def test_lifecycle_temp_test_expiration_and_owner():
    rules = [clean("ALLOW-TMP", 1, tags=["owner:net", "temp-vendor"], created=days_ago(100)),
             clean("test rule crushFTP", 2, created=days_ago(20)),
             clean("ALLOW-EXPIRED", 3, tags=["owner:net", "exp:2026-01-01"]),
             clean("ALLOW-SOON", 4, tags=["owner:net", "exp:2026-09-20"]),
             clean("ALLOW-BADEXP", 5, tags=["owner:net", "exp:someday"]),
             clean("ALLOW-NOOWNER", 6, tags=[])]
    report = run_hygiene(rules, now=NOW)
    temp = next(i for i in report.items if i.rule == "ALLOW-TMP" and i.code == "LIF001")
    assert temp.severity == "Critical"
    assert "LIF003" in codes(report, "ALLOW-TMP")
    assert "LIF002" in codes(report, "test rule crushFTP")
    assert "LIF004" in codes(report, "ALLOW-EXPIRED")
    assert "LIF005" in codes(report, "ALLOW-SOON")
    assert "LIF006" in codes(report, "ALLOW-BADEXP")
    assert "LIF007" in codes(report, "ALLOW-NOOWNER") and "LIF007" not in codes(report, "ALLOW-TMP")


def test_protected_tag_suppresses_temp_review():
    report = run_hygiene([clean("ALLOW-TMP", 1, tags=["owner:net", "temp", "do-not-delete"], created=days_ago(300))], now=NOW)
    assert not {"LIF001", "LIF003"} & codes(report)


def test_compliance_heuristics_use_whole_words():
    rules = [clean("PCI-IN", 1, fromzone=["WAN"], tozone=["PCI-Zone"], source=["any"]),
             clean("DESKTOPS", 2, fromzone=["cLAN"], tozone=["cDesktops"], source=["any"]),
             clean("SSH-IN", 3, fromzone=["untrust"], tozone=["dmz"], application=["ssh"]),
             clean("ANYSVC-IN", 4, fromzone=["Public Conf Rooms"], tozone=["dmz"], service=["any"])]
    report = run_hygiene(rules, now=NOW)
    assert {"PCI-1.3.1", "PCI-1.4.2"} <= codes(report, "PCI-IN")
    assert not [c for c in codes(report, "DESKTOPS") if c.startswith("PCI")]
    assert "CIS-MGMT" in codes(report, "SSH-IN")
    assert "CIS-SVC" in codes(report, "ANYSVC-IN")
    item = next(i for i in report.items if i.code == "PCI-1.3.1")
    assert item.severity == "Critical" and item.framework == "PCI DSS v4.0" and item.control == "1.3.1"


def test_tag_catalog_suggestions():
    rules = [clean("A", 1, tags=["owner:net", "Prod-Web"]), clean("B", 2, tags=["owner:net", "prod_web"]),
             clean("C", 3, tags=["owner:net", "Prod-Web"]), clean("D", 4, tags=["retired"], disabled=True),
             clean("E", 5, tags=["owner:net", "oneoff"])]
    catalog = {t.tag: t for t in run_hygiene(rules, now=NOW).tags}
    assert catalog["prod_web"].suggested_action == "Consolidate" and "Prod-Web" in catalog["prod_web"].reason
    assert catalog["Prod-Web"].suggested_action == "Keep"
    assert catalog["retired"].reason == "Used only by disabled rules"
    assert catalog["oneoff"].reason.startswith("Single-use")
    assert catalog["owner:net"].classification == "OWNER"


def test_incomplete_data_leaves_shadow_unrated():
    report = run_hygiene([clean(incomplete_fields=["Schedule"])], now=NOW)
    assert report.scores["shadow"] is None and report.scores["overall"] is not None


def test_disabled_analysis_excluded_from_score():
    report = run_hygiene([clean(source=["any"])], config={"lint": {"enabled": False}}, now=NOW)
    assert report.scores["lint"] is None and report.scores["security"] is None
    assert not [i for i in report.items if i.analysis == "lint"]


def test_cancel_hygiene():
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(AnalysisCancelled):
        run_hygiene([clean()], cancel=cancel, now=NOW)


def test_analyze_exports_hygiene_and_trend(tmp_path):
    first = analyze([rule(name="<b>broad</b>", source=["any"])], source="CSV: trend.csv")
    assert first.metadata["hygiene_grade"] in {"A", "B", "C", "D", "F"}
    folder = export_bundle(first, tmp_path)
    for name in ("hygiene.json", "hygiene.csv", "tags.csv", "hygiene_summary.json"):
        assert (folder / name).is_file()
    assert "<b>broad</b>" not in (folder / "report.html").read_text(encoding="utf-8")
    manifest = json.loads((folder / "manifest.json").read_text())
    assert "hygiene.json" in manifest

    second = analyze([rule(name="narrow")], source="CSV: trend.csv")
    attach_trend(second, tmp_path)
    assert second.hygiene.trend["direction"] == "improving"
    other = analyze([rule()], source="CSV: other.csv")
    attach_trend(other, tmp_path)
    assert other.hygiene.trend is None


def test_analyze_without_hygiene():
    result = analyze([rule()], hygiene=False)
    assert result.hygiene is None and "hygiene_score" not in result.metadata
