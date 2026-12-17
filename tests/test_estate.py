import hashlib
import json
import threading

import pytest

from estate import (PANORAMA_NOTE, analyze_estate, attach_estate_trends, export_estate, plan_scopes, policy_source)
from panos_reader import APIError
from policy_core import AnalysisCancelled
from test_policy_core import rule


class FakeEstateReader:
    def __init__(self, device_type="panorama", scopes=("DG-A", "DG-B"), fail=None, transport="api"):
        self.device_type, self.scopes, self.fail, self.transport = device_type, list(scopes), fail, transport
        self.warnings, self.calls = [], []

    def fetch_system_info(self):
        return {"hostname": "pano1", "model": "Panorama", "sw-version": "11.1.2", "device_type": self.device_type}

    def discover_scopes(self, device_type=None):
        return list(self.scopes)

    def fetch_rules_for(self, scope, rulebase):
        self.calls.append((scope, rulebase))
        if scope == self.fail:
            raise APIError("PAN-OS rejected the read request (code 7)")
        return [rule(f"{scope}-{rulebase}-allow", 1, scope=scope, location=rulebase, source=["any"])]

    def fetch_hit_counts_for(self, scope, rulebase):
        if rulebase != "local":
            return {}
        self.warnings.append(f"counter note {scope}")
        return {f"{scope}-local-allow": {"total": 0}}


def test_plan_scopes():
    assert plan_scopes("panorama", ["A"]) == [("shared", ["pre", "post"]), ("A", ["pre", "post"])]
    assert plan_scopes("panorama", ["A"], include_shared=False) == [("A", ["pre", "post"])]
    assert plan_scopes("panorama", ["shared", "A"], include_shared=True)[0] == ("shared", ["pre", "post"])
    assert plan_scopes("firewall", ["vsys1", "vsys2"]) == [("vsys1", ["local"]), ("vsys2", ["local"])]


def test_panorama_every_device_group_is_a_separate_result():
    reader = FakeEstateReader()
    progress = []
    estate = analyze_estate(reader, "https://pano.example:8443", progress=lambda i, n, s: progress.append((i, n, s)))
    assert [s.scope for s in estate.scopes] == ["shared", "DG-A", "DG-B"]
    assert progress == [(1, 3, "shared"), (2, 3, "DG-A"), (3, 3, "DG-B")]
    assert reader.calls == [("shared", "pre"), ("shared", "post"), ("DG-A", "pre"), ("DG-A", "post"), ("DG-B", "pre"), ("DG-B", "post")]
    dg = estate.scopes[1].result
    assert {r.location for r in dg.rules} == {"pre", "post"} and {r.scope for r in dg.rules} == {"DG-A"}
    assert dg.metadata["source"] == policy_source("pano.example", "DG-A", ["pre", "post"]) == "PAN-OS: pano.example | DG-A/pre+post | running configuration"
    assert PANORAMA_NOTE in dg.warnings and estate.host == "pano.example" and estate.transport == "api"
    assert estate.summary()["successful"] == 3


def test_failed_scope_does_not_abort_estate():
    estate = analyze_estate(FakeEstateReader(fail="DG-A"), "pano.example")
    statuses = {s.scope: s.summary()["status"] for s in estate.scopes}
    assert statuses == {"shared": "ok", "DG-A": "failed", "DG-B": "ok"}
    assert "code 7" in estate.scopes[1].error
    assert estate.summary()["failed"] == 1


def test_firewall_vsys_counters_are_scope_keyed():
    reader = FakeEstateReader("firewall", ["vsys1", "vsys2"])
    estate = analyze_estate(reader, "fw.example", scopes=["vsys2"])
    assert [s.scope for s in estate.scopes] == ["vsys2"]
    result = estate.scopes[0].result
    assert result.rules[0].hits_total == 0
    assert "counter note vsys2" in result.warnings and "counter note vsys2" in estate.warnings


def test_estate_cancellation():
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(AnalysisCancelled):
        analyze_estate(FakeEstateReader(), "pano.example", cancel=cancel)


def test_export_estate_structure_manifest_and_escaping(tmp_path):
    reader = FakeEstateReader(scopes=["<b>DG</b>", "Branch Offices"], fail="Branch Offices")
    folder = export_estate(analyze_estate(reader, "pano.example"), tmp_path)
    assert folder.name.startswith("panos_estate_")
    summary = json.loads((folder / "estate_summary.json").read_text(encoding="utf-8"))
    rows = {r["scope"]: r for r in summary["scopes"]}
    assert rows["shared"]["folder"] == "01_shared" and rows["<b>DG</b>"]["folder"] == "02_b_DG_b"
    assert rows["Branch Offices"]["status"] == "failed" and "folder" not in rows["Branch Offices"]
    index = (folder / "index.html").read_text(encoding="utf-8")
    assert "<b>DG</b>" not in index and "&lt;b&gt;DG&lt;/b&gt;" in index and "02_b_DG_b/report.html" in index
    for name in ("report.html", "hygiene.json", "manifest.json"):
        assert (folder / "02_b_DG_b" / name).is_file()
    for name, digest in json.loads((folder / "manifest.json").read_text()).items():
        assert hashlib.sha256((folder / name).read_bytes()).hexdigest() == digest
    assert not list(tmp_path.glob(".panos-estate-staging-*"))


def test_estate_xlsx_and_trend(tmp_path):
    export_estate(analyze_estate(FakeEstateReader(scopes=["DG-A"]), "pano.example"), tmp_path, xlsx=True)
    assert list(tmp_path.glob("panos_estate_*/02_DG-A/analysis.xlsx"))
    second = analyze_estate(FakeEstateReader(scopes=["DG-A"]), "pano.example")
    attach_estate_trends(second, tmp_path)
    assert all(s.result.hygiene.trend is not None for s in second.scopes)
