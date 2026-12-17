"""Read-only, rule-level review queue for the desktop, workbook and CSV exports."""
from __future__ import annotations

import csv
from collections import defaultdict
from pathlib import Path

from hygiene import SEVERITY_RANK
from policy_core import AnalysisResult, spreadsheet_safe


REVIEW_COLUMNS = (
    "rank", "severity", "scope", "position", "rule", "action", "top_issue",
    "active", "new", "at_severity", "new_at_severity", "accepted",
    "hits", "last_hit", "counter_since", "disabled", "tags",
    "issues", "next_steps", "evidence", "item_ids", "waiver_ids",
)
ESTATE_REVIEW_COLUMNS = ("rank", "scope_rank", "input_scope", "source", *REVIEW_COLUMNS[1:])

# Several checks can describe one review task. Consolidate only when two or
# more of the named checks are open. Their individual evidence remains intact.
_COMMON_STEPS = (
    ({"No security profile", "SEC006", "NIST-SI-3"},
     "Verify effective threat inspection and identify any missing security profiles."),
    ({"Session end logging disabled", "LOG001", "NIST-AU-12", "HIPAA-164.312(b)"},
     "Check session-end logging and confirm that logs reach the expected audit destination."),
    ({"Broad allow", "SEC001", "SEC002", "SEC003", "SEC004", "CIS-SVC", "NIST-AC-4", "NIST-CM-7"},
     "Confirm which sources, destinations, applications and services the owner needs. "
     "Review narrower matches for any unrestricted fields."),
    ({"Action conflict", "CON001"},
     "Compare the intended actions with the rule order and all qualifiers in the effective policy."),
    ({"Duplicate rule", "DUP001"},
     "Compare profiles, logging, ordering and ownership before considering consolidation."),
    ({"Disabled rule", "CFG001"},
     "Confirm ownership and retention requirements before deciding whether to retire this rule."),
)


def has_comparison(result: AnalysisResult) -> bool:
    """Do not promote items on the basis of an unrelated source."""
    changes = result.changes
    if not changes or changes.get("source_mismatch"):
        return False
    baseline = (changes.get("baseline") or {}).get("source")
    source = result.metadata.get("source")
    return not (baseline and source and baseline != source)


def _title(item):
    return f"{item.code} {item.title}" if hasattr(item, "code") else item.category


def _one_line(value):
    return " ".join(str(value or "").split())


def _summarize(items):
    """Keep every issue and its confidence, combining identical actions and evidence."""
    issues, steps, evidence = [], {}, defaultdict(list)
    codes = {getattr(item, "code", item.category) for item, _ in items}
    common = {code: step for group, step in _COMMON_STEPS if len(group & codes) > 1 for code in group}
    for item, is_new in items:
        title = _title(item)
        issues.append(f"[{item.severity}{' · new' if is_new else ''}] {title}")
        step = common.get(getattr(item, "code", item.category)) or _one_line(item.recommendation)
        if step:
            steps.setdefault(step.casefold(), step)
        details = dict.fromkeys((_one_line(getattr(item, "message", "")), _one_line(item.evidence)))
        detail = " · ".join(filter(None, details))
        if detail:
            evidence[detail].append(f"{title} ({item.confidence} confidence)")
    return {
        "issues": "\n".join(issues),
        "next_steps": "\n".join(steps.values()),
        "evidence": "\n".join(f"{', '.join(names)} — {detail}" for detail, names in evidence.items()),
        "item_ids": ", ".join(item.id for item, _ in items),
    }


def _priority(row):
    # New lower-severity items never outrank a new item at the highest severity.
    return (SEVERITY_RANK.get(row["severity"], 99), not row["new_at_severity"],
            -row["at_severity"], -row["active"], row["scope"], row["position"], row["rule"])


def review_rows(result: AnalysisResult) -> list[dict]:
    """Return flat, JSON-compatible rows in review order. Unknown counts stay null.

    An accepted item contributes only to the accepted count and waiver references.
    Match exactly on rulebase-qualified scope, name and position, including for
    imported CSVs where identical names can occur in different rulebases.
    """
    compared = has_comparison(result)
    grouped = defaultdict(list)
    accepted = defaultdict(list)
    for kind, items in (("findings", result.findings),
                        ("hygiene", result.hygiene.items if result.hygiene else ())):
        new = {change["id"] for change in result.changes.get(kind, ())
               if change.get("change") == "new" and change.get("id")} if compared else set()
        for item in items:
            key = item.scope, item.rule, item.position
            if item.waiver:
                accepted[key].append(item.waiver)
            else:
                grouped[key].append((item, item.id in new))

    rows = []
    for rule in result.rules:
        scope = f"{rule.scope}/{rule.location or 'local'}"
        key = scope, rule.name, rule.position
        items = grouped.get(key)
        if not items:
            continue
        items.sort(key=lambda pair: (SEVERITY_RANK.get(pair[0].severity, 99),
                                     not pair[1], _title(pair[0]), pair[0].id))
        top = items[0][0]
        at_severity = [is_new for item, is_new in items if item.severity == top.severity]
        waivers = accepted.get(key, ())
        rows.append({
            "rank": 0, "severity": top.severity, "scope": scope, "position": rule.position,
            "rule": rule.name, "action": rule.action, "top_issue": _title(top),
            "active": len(items), "new": sum(is_new for _, is_new in items) if compared else None,
            "at_severity": len(at_severity), "new_at_severity": sum(at_severity) if compared else None,
            "accepted": len(waivers), "hits": rule.hits_total, "last_hit": rule.last_hit or "",
            "counter_since": rule.counter_since or "", "disabled": rule.disabled,
            "tags": ", ".join(sorted(rule.tags)), **_summarize(items),
            "waiver_ids": ", ".join(sorted(set(waivers))),
        })
    rows.sort(key=_priority)
    for rank, row in enumerate(rows, 1):
        row["rank"] = rank
    return rows


def estate_review_rows(estate) -> list[dict]:
    """Rank the entire estate while retaining links to each scope's own queue."""
    rows = []
    for scope in estate.successful:
        source = scope.result.metadata.get("source") or estate.host
        for row in review_rows(scope.result):
            row.update(scope_rank=row["rank"], input_scope=scope.scope, source=source)
            rows.append(row)
    rows.sort(key=lambda r: (_priority(r), r["input_scope"], r["source"]))
    for rank, row in enumerate(rows, 1):
        row["rank"] = rank
    return rows


def review_ticket(row: dict, metadata: dict) -> str:
    """Plain-text ticket for a human reviewer. Does not create or send anything."""
    new = "no comparable baseline" if row["new"] is None else f"{row['new']} new"
    hits = "unknown usage" if row["hits"] is None else f"{row['hits']:,} observed hits"
    lines = [
        f"[{row['severity']}] Review {row['rule']} — {row['top_issue']}",
        f"{row['scope']} · position {row['position']} · {row['action']} · "
        f"{'disabled' if row['disabled'] else 'enabled'}",
        f"{row['active']} active · {new} · {row['accepted']} accepted",
        f"{hits} · last hit {row['last_hit'] or 'unknown'} · counter since {row['counter_since'] or 'unknown'}",
    ]
    if row["tags"]:
        lines.append(f"Tags  {row['tags']}")
    if row["waiver_ids"]:
        lines.append(f"Accepted risk  {row['waiver_ids']}")
    lines += ["", "Review steps"]
    lines += [f"{i}. {step}" for i, step in enumerate(row["next_steps"].splitlines(), 1)]
    lines += ["Confirm the intended behavior with the owner and validate the effective policy before any change.",
              "", "Active items", row["issues"], "", "Evidence", row["evidence"],
              "", f"Item IDs  {row['item_ids']}"]
    for key, title in (("source", "Source"), ("generated_at", "Analyzed"), ("snapshot_sha256", "Snapshot SHA-256")):
        if metadata.get(key):
            lines.append(f"{title}  {metadata[key]}")
    return "\n".join(lines)


def _write_csv(path, columns, rows):
    with Path(path).open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: spreadsheet_safe(row[key]) for key in columns})


def write_review_csv(result: AnalysisResult, path, *, rows=None) -> None:
    """By default export all rules in rank order. The desktop can pass a filtered view."""
    _write_csv(path, REVIEW_COLUMNS, review_rows(result) if rows is None else rows)


def write_estate_queue(estate, path) -> None:
    """Export successful scopes only, with both estate and original scope ranks."""
    _write_csv(path, ESTATE_REVIEW_COLUMNS, estate_review_rows(estate))
