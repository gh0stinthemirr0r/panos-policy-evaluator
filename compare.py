"""Drift between a baseline audit bundle and the current result.

Rules are matched by (scope, rulebase, name); a removed and an added rule that share a PAN-OS UUID are
reported as a rename. Findings and hygiene items are matched by their stable ids, so "new" and
"resolved" mean exactly that. Bundles written by 4.x (schema 2) and 5.x (schema 3) are accepted.
"""
from __future__ import annotations

import csv
import datetime as dt
import json
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from integrity import entry_kind, read_document, verify_report
from resolution_snapshot import changed_references, load_snapshot

COMPARED_FIELDS = ("action", "disabled", "fromzone", "tozone", "source", "destination", "application", "service",
                   "source_user", "url_category", "source_device", "destination_device", "negate_source",
                   "negate_destination", "schedule", "profile_setting", "log_setting", "log_start", "log_end",
                   "rule_type", "tags", "description", "extra_qualifiers", "uuid", "incomplete_fields")
CHANGE_COLUMNS = ("kind", "change", "scope", "rule", "detail", "severity", "id")
RANK = {"Critical": -1, "High": 0, "Medium": 1, "Low": 2, "Info": 3}


def _normalize(value):
    if isinstance(value, (list, tuple, set)):
        return sorted(str(v) for v in value)
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True)
    return value


def _rule_key(rule: Dict[str, Any]):
    return (rule.get("scope") or "", rule.get("location") or "", rule.get("name") or "")


def _scope_label(rule: Dict[str, Any]) -> str:
    return f"{rule.get('scope') or ''}/{rule.get('location') or 'local'}"


def _baseline_folder(path: Path) -> Path:
    if entry_kind(path) == "file":
        if path.name != "analysis.json":
            raise ValueError("Choose a baseline folder or its analysis.json")
        path = path.parent
    if entry_kind(path) != "directory":
        raise ValueError(f"Baseline not found: {path}")
    return path


def _items(data: dict, key: str) -> list:
    items = data.get(key, [])
    if not isinstance(items, list):
        raise ValueError(f"Baseline {key} must be a list")
    seen = set()
    for item in items:
        if (not isinstance(item, dict) or not item.get("id")
                or not all(isinstance(item.get(k, ""), str) for k in
                           ("id", "severity", "scope", "rule", "category", "code", "message", "title", "evidence", "waiver"))
                or item.get("severity") not in RANK or item["id"] in seen):
            raise ValueError(f"Invalid or duplicate baseline {key} record")
        seen.add(item["id"])
    return items


def _analysis(folder: Path) -> dict:
    """Read the authoritative identity from analysis.json, independent of discovery hints."""
    data = read_document(folder / "analysis.json")
    if (not data or not isinstance(data.get("rules"), list) or not isinstance(data.get("metadata"), dict)
            or not all(isinstance(data["metadata"].get(k, ""), str) for k in
                       ("source", "generated_at", "snapshot_sha256", "objects_sha256"))):
        raise ValueError(f"Missing or invalid baseline analysis.json in {folder}")
    return data


def load_baseline(path) -> Dict[str, Any]:
    """Read comparison fields only. Older bundles may omit hygiene and resolution data."""
    folder = _baseline_folder(Path(path))
    payload = _analysis(folder)
    keys, positions = set(), set()
    for rule in payload["rules"]:
        if (not isinstance(rule, dict) or not rule.get("name")
                or not all(isinstance(rule.get(k, ""), str) for k in ("name", "scope", "uuid"))
                or not isinstance(rule.get("location"), (str, type(None)))
                or type(rule.get("position")) is not int or rule["position"] < 1
                or _rule_key(rule) in keys or (*_rule_key(rule)[:2], rule["position"]) in positions):
            raise ValueError("Invalid or duplicate baseline rule in analysis.json")
        rule.setdefault("scope", "")
        for field in ("source", "destination", "application", "service", "incomplete_fields"):
            tokens = rule.get(field, [])
            if not isinstance(tokens, list) or not all(isinstance(t, str) for t in tokens):
                raise ValueError(f"Invalid baseline rule field {field} in analysis.json")
        keys.add(_rule_key(rule))
        positions.add((*_rule_key(rule)[:2], rule["position"]))
    hygiene = read_document(folder / "hygiene.json")
    if hygiene is not None and (not isinstance(hygiene.get("scores"), dict) or "items" not in hygiene):
        raise ValueError("Missing baseline scores or items in hygiene.json")
    scores = (hygiene or {}).get("scores", {})
    for score in (scores.get("overall"), payload["metadata"].get("hygiene_score")):
        if score is not None and (type(score) not in (int, float) or not 0 <= score <= 100):
            raise ValueError("Invalid baseline health score")
    return {"path": str(folder), "metadata": payload["metadata"], "rules": payload["rules"],
            "objects": load_snapshot(read_document(folder / "resolution.json")),
            "findings": _items(payload, "findings"), "hygiene_items": _items(hygiene or {}, "items"),
            "scores": scores}


def _bundle_source(folder: Path):
    """Read a small discovery hint if possible. Only comparable UTC timestamps are ranked."""
    try:
        if entry_kind(folder) != "directory" or entry_kind(folder / "analysis.json") != "file":
            return None
        for filename in ("hygiene_summary.json", "analysis.json"):
            try:
                data = read_document(folder / filename)
                if not data:
                    continue
                info = data.get("metadata") if filename == "analysis.json" else data
                if (not isinstance(info, dict) or not isinstance(info.get("source"), str)
                        or not isinstance(info.get("generated_at"), str)):
                    continue
                stamp = dt.datetime.fromisoformat(info["generated_at"].replace("Z", "+00:00"))
                if stamp.tzinfo is None:
                    stamp = stamp.replace(tzinfo=dt.timezone.utc)
                return info["source"], stamp.astimezone(dt.timezone.utc)
            except (OSError, ValueError, OverflowError):
                continue
    except (OSError, ValueError):
        pass
    return None


def _candidates(root: Path, auto: bool):
    """Inspect direct children and, for automatic discovery, one extra level for estates."""
    for child in sorted(root.iterdir()):
        if auto and not child.name.startswith("panos_"):
            continue
        try:
            if entry_kind(child) != "directory":
                continue
            if auto and child.name.startswith("panos_estate_"):
                yield from sorted(child.iterdir())
            else:
                yield child
        except (ValueError, OSError):
            continue


def _latest(root: Path, source: str, auto: bool, cache: dict) -> Optional[Path]:
    key = ("sources", root.absolute(), auto)
    if key not in cache:
        latest = {}
        for candidate in _candidates(root, auto):
            info = _bundle_source(candidate)
            if info is None:
                continue
            label, stamp = info
            if label not in latest or stamp >= latest[label][0]:
                latest[label] = (stamp, candidate)
        cache[key] = latest
    match = cache[key].get(source)
    return match[1] if match else None


def find_baseline(output_dir, source: str) -> Optional[Path]:
    """Most recent earlier bundle for the same source (single bundles and scopes inside estate exports)."""
    folder = Path(output_dir) if output_dir else None
    if folder is None or entry_kind(folder) != "directory":
        return None
    return _latest(folder, source, True, {})


def _current_payload(result) -> Dict[str, Any]:
    report = getattr(result, "hygiene", None)
    return {"metadata": result.metadata, "rules": [asdict(r) for r in result.rules], "objects": result.objects,
            "findings": [asdict(f) for f in result.findings],
            "hygiene_items": [asdict(i) for i in report.items] if report is not None else [],
            "scores": dict(report.scores) if report is not None else {}}


def compare(baseline: Dict[str, Any], current) -> Dict[str, Any]:
    """Change report from `baseline` (load_baseline) to `current` (an AnalysisResult or payload dict)."""
    now = current if isinstance(current, dict) else _current_payload(current)
    before = {_rule_key(r): r for r in baseline["rules"]}
    after = {_rule_key(r): r for r in now["rules"]}
    rules: List[Dict[str, Any]] = []
    added = [k for k in after if k not in before]
    removed = {k for k in before if k not in after}
    # A repeated UUID in a single rulebase does not identify a unique rename.
    old_counts = Counter((*k[:2], r.get("uuid")) for k, r in before.items() if r.get("uuid"))
    new_counts = Counter((*k[:2], r.get("uuid")) for k, r in after.items() if r.get("uuid"))
    by_uuid = {(*k[:2], before[k]["uuid"]): k for k in removed if before[k].get("uuid")}
    old_objects, new_objects = baseline.get("objects"), now.get("objects")
    old_hash = baseline["metadata"].get("objects_sha256")
    new_hash = now["metadata"].get("objects_sha256")

    def differences(old, new):
        return _field_changes(old, new) + changed_references(old_objects, new_objects, old, new)

    renamed = set()
    for key in added:
        uuid = after[key].get("uuid")
        identity = (*key[:2], uuid)
        old_key = by_uuid.get(identity)
        if old_key is not None and old_counts[identity] == new_counts[identity] == 1:
            renamed.add(key)
            removed.remove(old_key)
            rules.append({"change": "renamed", "scope": _scope_label(after[key]), "rule": key[2],
                          "detail": f"renamed from '{old_key[2]}' (uuid {uuid})",
                          "position_before": before[old_key].get("position"), "position_after": after[key].get("position"),
                          "fields": differences(before[old_key], after[key])})
    for key in added:
        if key not in renamed:
            rule = after[key]
            rules.append({"change": "added", "scope": _scope_label(rule), "rule": key[2], "detail":
                          f"{rule.get('action')} at position {rule.get('position')}", "position_before": None,
                          "position_after": rule.get("position"), "fields": []})
    for key in removed:
        rule = before[key]
        rules.append({"change": "removed", "scope": _scope_label(rule), "rule": key[2], "detail":
                      f"{rule.get('action')} at position {rule.get('position')}", "position_before": rule.get("position"),
                      "position_after": None, "fields": []})
    for key in after:
        if key not in before:
            continue
        changes = differences(before[key], after[key])
        moved = before[key].get("position") != after[key].get("position")
        if changes:
            rules.append({"change": "modified", "scope": _scope_label(after[key]), "rule": key[2],
                          "detail": ", ".join(c["field"] for c in changes) + (" (and moved)" if moved else ""),
                          "position_before": before[key].get("position"), "position_after": after[key].get("position"),
                          "fields": changes})
        elif moved:
            rules.append({"change": "moved", "scope": _scope_label(after[key]), "rule": key[2],
                          "detail": f"position {before[key].get('position')} → {after[key].get('position')}",
                          "position_before": before[key].get("position"), "position_after": after[key].get("position"),
                          "fields": []})
    order = {"added": 0, "removed": 1, "renamed": 2, "modified": 3, "moved": 4}
    rules.sort(key=lambda c: (order[c["change"]], c["scope"], c["position_after"] or c["position_before"] or 0, c["rule"]))
    findings = _item_changes(baseline["findings"], now["findings"], "category", "evidence")
    hygiene = _item_changes(baseline["hygiene_items"], now["hygiene_items"], "code", "message")
    escalations = _escalations(baseline, now)
    score_before = (baseline.get("scores") or {}).get("overall")
    if score_before is None:
        score_before = baseline["metadata"].get("hygiene_score")
    score_after = (now.get("scores") or {}).get("overall")
    if score_after is None:
        score_after = now["metadata"].get("hygiene_score")
    summary = {
        "resolution_compared": old_objects is not None and new_objects is not None,
        "object_inventory_changed": old_hash != new_hash if old_hash and new_hash else None,
        "rules_with_resolution_changes": sum(any("before_set" in f for f in c["fields"]) for c in rules),
        "escalations": len(escalations),
        "rules_added": sum(c["change"] == "added" for c in rules),
        "rules_removed": sum(c["change"] == "removed" for c in rules),
        "rules_renamed": sum(c["change"] == "renamed" for c in rules),
        "rules_modified": sum(c["change"] == "modified" for c in rules),
        "rules_moved": sum(c["change"] == "moved" for c in rules),
        "findings_new": sum(c["change"] == "new" for c in findings),
        "findings_resolved": sum(c["change"] == "resolved" for c in findings),
        "findings_persisting": len({f["id"] for f in baseline["findings"]} & {f["id"] for f in now["findings"]}),
        "hygiene_new": sum(c["change"] == "new" for c in hygiene),
        "hygiene_resolved": sum(c["change"] == "resolved" for c in hygiene),
        "score_before": score_before, "score_after": score_after,
        "score_delta": None if score_before is None or score_after is None else round(score_after - score_before, 1),
    }
    summary["total_rule_changes"] = sum(summary[k] for k in ("rules_added", "rules_removed", "rules_renamed",
                                                              "rules_modified", "rules_moved"))
    return {
        "baseline": {"path": baseline.get("path", ""), "source": baseline["metadata"].get("source", ""),
                     "generated_at": baseline["metadata"].get("generated_at", ""),
                     "snapshot_sha256": baseline["metadata"].get("snapshot_sha256", ""),
                     "objects_sha256": old_hash,
                     "engine_version": baseline["metadata"].get("engine_version", "")},
        "current": {"source": now["metadata"].get("source", ""), "generated_at": now["metadata"].get("generated_at", ""),
                    "objects_sha256": new_hash,
                    "snapshot_sha256": now["metadata"].get("snapshot_sha256", "")},
        "identical_snapshot": bool(baseline["metadata"].get("snapshot_sha256")) and not rules and old_hash == new_hash
                              and baseline["metadata"].get("snapshot_sha256") == now["metadata"].get("snapshot_sha256"),
        "summary": summary, "rules": rules, "findings": findings, "hygiene": hygiene, "escalations": escalations,
    }


def _field_changes(before: Dict[str, Any], after: Dict[str, Any]) -> List[Dict[str, Any]]:
    changes = []
    defaults = {"uuid": "", "incomplete_fields": []}
    for name in COMPARED_FIELDS:
        old = _normalize(before.get(name, defaults.get(name)))
        new = _normalize(after.get(name, defaults.get(name)))
        if old != new:
            changes.append({"field": name, "before": old, "after": new})
    return changes


def _escalations(baseline, now):
    """Existing IDs with higher severity or a waiver that no longer applies."""
    changes = []
    for kind, key in (("findings", "findings"), ("hygiene", "hygiene_items")):
        previous = {item["id"]: item for item in baseline[key] if item.get("id")}
        for item in now[key]:
            old = previous.get(item.get("id"))
            if not old or item.get("waiver"):
                continue
            severity, prior = item.get("severity", ""), old.get("severity", "")
            if old.get("waiver") or RANK.get(severity, 9) < RANK.get(prior, 9):
                changes.append({"id": item["id"], "kind": kind, "severity": severity,
                                "prior_severity": prior, "prior_waiver": old.get("waiver", ""),
                                "rule": item.get("rule", ""), "scope": item.get("scope", "")})
    return sorted(changes, key=lambda x: (RANK.get(x["severity"], 9), x["scope"], x["rule"], x["kind"], x["id"]))


def _item_changes(before: Iterable[Dict[str, Any]], after: Iterable[Dict[str, Any]], code_key: str, text_key: str):
    old = {i["id"]: i for i in before if i.get("id")}
    new = {i["id"]: i for i in after if i.get("id")}
    changes = []
    for change, source, ids in (("new", new, new.keys() - old.keys()), ("resolved", old, old.keys() - new.keys())):
        for item_id in ids:
            item = source[item_id]
            changes.append({"change": change, "id": item_id, "severity": item.get("severity", ""),
                            "code": item.get(code_key, ""), "rule": item.get("rule", ""), "scope": item.get("scope", ""),
                            "detail": item.get(text_key, "") or item.get("title", "")})
    changes.sort(key=lambda c: (c["change"] != "new", RANK.get(c["severity"], 9), c["scope"], c["rule"], c["code"], c["id"]))
    return changes


def change_rows(changes: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Flat rows for changes.csv and the workbook."""
    rows = [{"kind": "rule", "change": c["change"], "scope": c["scope"], "rule": c["rule"], "detail": c["detail"] + (
        "" if not c["fields"] else " | " + "; ".join(f"{f['field']}: {f['before']} → {f['after']}" for f in c["fields"])),
        "severity": "", "id": ""} for c in changes["rules"]]
    for kind in ("findings", "hygiene"):
        rows += [{"kind": kind[:-1] if kind == "findings" else "hygiene", "change": c["change"], "scope": c["scope"],
                  "rule": c["rule"], "detail": f"{c['code']}: {c['detail']}", "severity": c["severity"], "id": c["id"]}
                 for c in changes[kind]]
    for item in changes.get("escalations", []):
        detail = f"{item['prior_severity']} → {item['severity']}"
        if item["prior_waiver"]:
            detail += f" · waiver {item['prior_waiver']} no longer applies"
        rows.append({"kind": "finding" if item["kind"] == "findings" else "hygiene", "change": "escalated",
                     "scope": item["scope"], "rule": item["rule"], "detail": detail,
                     "severity": item["severity"], "id": item["id"]})
    return rows


def write_changes(changes: Dict[str, Any], folder: Path) -> None:
    (folder / "changes.json").write_text(json.dumps(changes, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    from policy_core import spreadsheet_safe
    with (folder / "changes.csv").open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(CHANGE_COLUMNS))
        writer.writeheader()
        writer.writerows({k: spreadsheet_safe(v) for k, v in row.items()} for row in change_rows(changes))


def _resolve(spec, source, output_dir, cache):
    if not spec:
        return None
    if str(spec).lower() == "auto":
        if not output_dir or entry_kind(Path(output_dir)) != "directory":
            return None
        return _latest(Path(output_dir), source, True, cache)
    folder = _baseline_folder(Path(spec))
    if entry_kind(folder / "analysis.json") == "file":
        return folder
    return _latest(folder, source, False, cache)


def resolve_baseline(spec, source: str, output_dir=None) -> Optional[Path]:
    """`auto` (latest earlier bundle for the source), a bundle folder, an analysis.json, or an estate folder."""
    return _resolve(spec, source, output_dir, {})


def verified_baseline(spec, source: str, output_dir, cache: dict) -> Path:
    """Resolve a CI baseline, verify its enclosing estate and require an exact source.

    Share a fresh cache across scopes of one invocation. Never reuse it across runs.
    """
    folder = _resolve(spec, source, output_dir, cache)
    if not folder:
        raise ValueError(f"No matching baseline for {source}. Export one before using --fail-on-new.")
    parent = folder.parent
    if entry_kind(parent) != "directory":
        raise ValueError(f"Missing baseline parent directory {parent}")
    estate = parent.name.startswith("panos_estate_") or entry_kind(parent / "estate_summary.json") != "missing"
    root = parent if estate else folder
    key = ("verification", root.absolute())
    if key not in cache:
        cache[key] = verify_report(root)
    check = cache[key]
    if not check.ok:
        raise ValueError(f"Baseline integrity check failed. {check.summary} {check.issues[0]}")
    if not source or _analysis(folder)["metadata"].get("source") != source:
        raise ValueError(f"No matching baseline for {source}. The source in analysis.json differs.")
    return folder


def attach_changes(result, baseline_path=None, output_dir=None) -> Optional[Dict[str, Any]]:
    """Compare against an explicit baseline, or the latest earlier bundle for the same source; store on the result."""
    source = result.metadata.get("source", "")
    path = resolve_baseline(baseline_path, source, output_dir) if baseline_path else (
        find_baseline(output_dir, source) if output_dir else None)
    if not path:
        result.changes = None
        return None
    result.changes = compare(load_baseline(path), result)
    if result.changes["baseline"]["source"] != source:
        result.changes["source_mismatch"] = True
        result.warnings.append(f"Baseline source differs ({result.changes['baseline']['source']}); rule matching uses "
                               f"scope, rulebase and name.")
    return result.changes
