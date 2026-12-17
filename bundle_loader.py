"""Reopen saved reports for offline review, including legacy bundles without match sets.

Check references and input types before constructing desktop models. Verification
of the file hashes is a separate operation in integrity.verify_report.
"""
from __future__ import annotations

import math
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional, Union, get_args, get_origin, get_type_hints

import resolution_snapshot as snapshot
from estate import EstateResult, ScopeResult
from hygiene import HygieneItem, HygieneReport, TagEntry
from integrity import entry_kind, estate_rows, read_document
from policy_core import AnalysisResult, Finding, Proposal, RuleLike, ShadowFinding


@lru_cache(maxsize=None)
def _schema(cls):
    return get_type_hints(cls)


def _matches(value, hint) -> bool:
    """Check JSON primitives, typed collections and optional fields in the saved models."""
    if hint is Any:
        return True
    if hint is float:
        return type(value) is int or (type(value) is float and math.isfinite(value))
    origin = get_origin(hint)
    if origin is Union:
        return any(_matches(value, option) for option in get_args(hint))
    if origin is list:
        item_type, = get_args(hint)
        return isinstance(value, list) and all(_matches(item, item_type) for item in value)
    if origin is dict:
        _, value_type = get_args(hint)  # JSON keys are strings.
        return isinstance(value, dict) and all(_matches(item, value_type) for item in value.values())
    return type(value) is hint


def _check(data, document: str, **required):
    if not isinstance(data, dict):
        raise ValueError(f"Expected an object in {document}")
    for key, hint in required.items():
        if key not in data or not _matches(data[key], hint):
            raise ValueError(f"Missing or invalid {key} in {document}")


def _build(cls, data):
    _check(data, cls.__name__)
    schema = _schema(cls)
    values = {k: v for k, v in data.items() if k in schema}
    _check(values, cls.__name__, **{key: schema[key] for key in values})
    try:
        return cls(**values)
    except TypeError as exc:
        raise ValueError(f"Invalid {cls.__name__} record. {exc}") from None


def _records(data, key, cls):
    records = data.get(key, [])
    if not isinstance(records, list):
        raise ValueError(f"Expected a list for {key}")
    try:
        return [_build(cls, row) for row in records]
    except ValueError as exc:
        raise ValueError(f"Invalid {key}. {exc}") from None


def _load_hygiene(folder: Path):
    data = read_document(folder / "hygiene.json")
    if data is None:
        return None
    data["items"] = _records(data, "items", HygieneItem)
    data["tags"] = _records(data, "tags", TagEntry)
    report = _build(HygieneReport, data)
    _check(report.usage_coverage, "hygiene.json", known=int, unknown=int, protected=int, recent=int)
    if report.trend:
        _check(report.trend, "hygiene.json", direction=str, overall_delta=Optional[float], previous_run=str)
    for issue in report.top_issues:
        _check(issue, "hygiene.json", code=str, severity=str, title=str, analysis=str, count=int, example_rule=str)
    return report


def _load_changes(folder: Path):
    data = read_document(folder / "changes.json")
    if data is None:
        return None
    _check(data, "changes.json", summary=dict, baseline=dict, rules=list[dict], findings=list[dict], hygiene=list[dict])
    _check(data["summary"], "changes.json", rules_added=int, rules_removed=int, rules_modified=int,
           rules_moved=int, rules_renamed=int, findings_new=int, findings_resolved=int, total_rule_changes=int,
           score_delta=Optional[float])
    _check(data["baseline"], "changes.json", generated_at=str, path=str)
    for row in data["rules"]:
        _check(row, "changes.json", change=str, scope=str, rule=str, detail=str, fields=list[dict])
        for field in row["fields"]:
            _check(field, "changes.json", field=str, before=Any, after=Any)
    for key in ("findings", "hygiene"):
        for row in data[key]:
            _check(row, "changes.json", change=str, scope=str, rule=str, detail=str, code=str, severity=str)
    if "escalations" in data:
        _check(data, "changes.json", escalations=list[dict])
        for row in data["escalations"]:
            _check(row, "changes.json", id=str, kind=str, rule=str, scope=str, severity=str,
                   prior_severity=str, prior_waiver=str)
    return data


def _load_provenance(folder: Path):
    data = read_document(folder / "provenance.json")
    if data is not None:
        _check(data, "provenance.json", **{k: v for k, v in
               {"transport": str, "evidence": dict, "collection": list[dict]}.items() if k in data})
    return data


def is_bundle(folder: Path) -> bool:
    return entry_kind(folder) == "directory" and entry_kind(folder / "analysis.json") == "file"


def is_estate(folder: Path) -> bool:
    return entry_kind(folder) == "directory" and entry_kind(folder / "estate_summary.json") == "file"


def load_result(folder) -> AnalysisResult:
    folder = Path(folder)
    if not is_bundle(folder):
        raise ValueError(f"{folder} is not an audit bundle (analysis.json missing or invalid)")
    payload = read_document(folder / "analysis.json")
    _check(payload, "analysis.json", rules=list, metadata=dict)
    rules = _records(payload, "rules", RuleLike)
    positions, names = set(), set()
    for rule in rules:
        scope = (rule.scope, rule.location)
        if rule.position < 1 or (scope, rule.position) in positions or (scope, rule.name) in names:
            raise ValueError("Expected unique rule names and positive, unique positions in each rulebase")
        positions.add((scope, rule.position))
        names.add((scope, rule.name))
    metadata = payload["metadata"]
    metadata["loaded_from"] = str(folder)
    metadata.setdefault("scope_note", "No scope note recorded in this report.")
    metadata.setdefault("known_counters", sum(r.hits_total is not None for r in rules))
    metadata.setdefault("snapshot_sha256", "")
    payload.setdefault("warnings", [])
    _check(payload, "analysis.json", warnings=list[str])
    _check(metadata, "analysis.json", source=str, scope_note=str, known_counters=int, snapshot_sha256=str)
    resolution = metadata.get("object_resolution", {})
    if not isinstance(resolution, dict) or any(not _matches(resolution.get(key, []), list[str])
                                              for key in ("unresolved_examples", "namespaces")):
        raise ValueError("Invalid object_resolution in analysis.json")
    result = AnalysisResult(rules, _records(payload, "findings", Finding), _records(payload, "shadows", ShadowFinding),
                            _records(payload, "merges", Proposal), metadata, payload["warnings"], _load_hygiene(folder))
    result.objects = snapshot.load_snapshot(read_document(folder / "resolution.json"))
    result.provenance = _load_provenance(folder)
    result.changes = _load_changes(folder)
    result.waivers = read_document(folder / "waivers_applied.json")
    if result.waivers is not None:
        _check(result.waivers, "waivers_applied.json", waivers=list[dict])
        for waiver in result.waivers["waivers"]:
            _check(waiver, "waivers_applied.json", id=str, owner=str, justification=str, expires=str)
    return result


def load_estate(folder) -> EstateResult:
    folder = Path(folder)
    if not is_estate(folder):
        raise ValueError(f"{folder} is not an estate export (estate_summary.json missing or invalid)")
    summary = read_document(folder / "estate_summary.json")
    rows = estate_rows(summary)
    defaults = {"host": folder.name, "device": {}, "transport": "api", "warnings": [], "generated_at": ""}
    summary = {**defaults, **summary}
    _check(summary, "estate_summary.json", host=str, device=dict, transport=str, warnings=list[str], generated_at=str)
    scopes = []
    for row in rows:
        rulebases = [r for r in row.get("rulebases", "").split("+") if r]
        if row["status"] == "ok" and is_bundle(folder / row["folder"]):
            scopes.append(ScopeResult(row["scope"], rulebases, load_result(folder / row["folder"])))
        else:
            scopes.append(ScopeResult(row["scope"], rulebases, error=row.get("error") or "not exported"))
    return EstateResult(summary["host"], summary["device"], summary["transport"], scopes, summary["warnings"],
                        summary["generated_at"], _load_provenance(folder))


def load_report(path) -> EstateResult:
    """Any saved report: an estate folder, a bundle folder, or a file inside either. Single bundles become one scope."""
    path = Path(path)
    folder = path.parent if entry_kind(path) == "file" else path
    if is_estate(folder):
        if is_bundle(folder):
            raise ValueError("Ambiguous report with both estate_summary.json and analysis.json")
        return load_estate(folder)
    if is_bundle(folder):
        result = load_result(folder)
        source = result.metadata.get("source", folder.name)
        transport = "csv" if source.startswith("CSV:") else (result.provenance or {}).get("transport", "api")
        scope = result.rules[0].scope if result.rules and transport != "csv" else ("CSV import" if transport == "csv" else folder.name)
        rulebases = sorted({r.location for r in result.rules if r.location}) if transport != "csv" else []
        return EstateResult(source.split("|")[0].replace("PAN-OS:", "").replace("CSV:", "").strip() or folder.name,
                            {}, transport, [ScopeResult(scope, rulebases, result)],
                            generated_at=result.metadata.get("generated_at", ""))
    raise ValueError(f"No audit bundle found at {path}. Choose a panos_* or panos_estate_* folder.")
