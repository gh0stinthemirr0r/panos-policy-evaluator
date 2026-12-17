"""Machine-readable results for CI/CD and security tooling: SARIF 2.1.0 and JUnit XML.

SARIF results use logical locations (scope / rulebase / rule) and stable fingerprints (the finding id),
so code-scanning dashboards track the same issue across runs. Waived items are emitted as SARIF
suppressions with the waiver justification. JUnit reports one test case per rule; a rule fails when it
has an unwaived finding at or above the chosen severity.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from app_info import APP_NAME, APP_VERSION, INFORMATION_URI

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVELS = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}
RANK = {"Critical": -1, "High": 0, "Medium": 1, "Low": 2, "Info": 3}
SECURITY_SEVERITY = {"Critical": "9.5", "High": "8.0", "Medium": "5.0", "Low": "2.0", "Info": "0.0"}


def _slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", text).strip("-").upper() or "ITEM"


def _items(result) -> List[Dict[str, Any]]:
    """Findings and hygiene items as one uniform list."""
    items = [{"rule_id": "PANOS-" + _slug(f.category), "name": f.category, "severity": f.severity, "id": f.id,
              "rule": f.rule, "position": f.position, "scope": f.scope, "message": f.evidence,
              "help": f.recommendation, "confidence": f.confidence, "waiver": getattr(f, "waiver", ""),
              "kind": "finding", "tags": ["policy"]} for f in result.findings]
    report = getattr(result, "hygiene", None)
    if report is not None:
        items += [{"rule_id": "HYG-" + _slug(i.code), "name": f"{i.code} {i.title}", "severity": i.severity, "id": i.id,
                   "rule": i.rule, "position": i.position, "scope": i.scope, "message": i.message,
                   "help": i.recommendation, "confidence": i.confidence, "waiver": getattr(i, "waiver", ""),
                   "kind": "hygiene", "tags": ["hygiene", i.analysis] + ([i.framework] if i.framework else [])}
                  for i in report.items]
    return items


def _waiver_text(result, waiver_id: str) -> str:
    for waiver in ((getattr(result, "waivers", None) or {}).get("waivers") or []):
        if waiver.get("id") == waiver_id:
            return f"{waiver_id}: {waiver.get('justification', '')} (owner {waiver.get('owner', '')}, expires {waiver.get('expires', '')})"
    return waiver_id


def sarif_run(result, artifact: Optional[str] = None) -> Dict[str, Any]:
    items = _items(result)
    rules, index = [], {}
    for item in items:
        if item["rule_id"] in index:
            continue
        index[item["rule_id"]] = len(rules)
        rules.append({"id": item["rule_id"], "name": item["name"],
                      "shortDescription": {"text": item["name"]},
                      "fullDescription": {"text": item["help"]},
                      "help": {"text": item["help"]},
                      "defaultConfiguration": {"level": LEVELS.get(item["severity"], "note")},
                      "properties": {"tags": item["tags"], "security-severity": SECURITY_SEVERITY.get(item["severity"], "0.0")}})
    results = []
    for item in items:
        entry: Dict[str, Any] = {
            "ruleId": item["rule_id"], "ruleIndex": index[item["rule_id"]],
            "level": LEVELS.get(item["severity"], "note"),
            "message": {"text": f"{item['rule']} (position {item['position']}, {item['scope']}): {item['message']}"},
            "locations": [{"logicalLocations": [{"name": item["rule"], "kind": "member",
                                                 "fullyQualifiedName": f"{item['scope']}/{item['rule']}"}]}],
            "partialFingerprints": {"panosItemId/v1": item["id"]},
            "properties": {"severity": item["severity"], "confidence": item["confidence"], "kind": item["kind"],
                           "scope": item["scope"], "position": item["position"]},
        }
        if artifact:
            entry["locations"][0]["physicalLocation"] = {"artifactLocation": {"uri": artifact}}
        if item["waiver"]:
            entry["suppressions"] = [{"kind": "external", "status": "accepted",
                                      "justification": _waiver_text(result, item["waiver"])}]
        results.append(entry)
    metadata = result.metadata
    run: Dict[str, Any] = {
        "tool": {"driver": {"name": APP_NAME, "version": APP_VERSION, "semanticVersion": f"{APP_VERSION}.0",
                            "informationUri": INFORMATION_URI, "rules": rules}},
        "automationDetails": {"id": f"panos-policy/{metadata.get('source', '')}"},
        "results": results,
        "properties": {"source": metadata.get("source", ""), "snapshotSha256": metadata.get("snapshot_sha256", ""),
                       "hygieneScore": metadata.get("hygiene_score"), "hygieneGrade": metadata.get("hygiene_grade"),
                       "engineVersion": metadata.get("engine_version", "")},
    }
    if artifact:
        run["artifacts"] = [{"location": {"uri": artifact}}]
    return run


def to_sarif(results: Iterable, artifact: Optional[str] = None) -> Dict[str, Any]:
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [sarif_run(r, artifact) for r in results]}


def write_sarif(results: Iterable, path, artifact: Optional[str] = None) -> Path:
    path = Path(path)
    path.write_text(json.dumps(to_sarif(list(results), artifact), indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def to_junit(results: Iterable, fail_on: str = "High", flow_suites=()) -> ET.Element:
    threshold = RANK.get(fail_on, 0)
    suites = ET.Element("testsuites", name=APP_NAME)
    total = failures = skipped = 0
    for result in results:
        items = _items(result)
        by_rule: Dict[tuple, List[Dict[str, Any]]] = {}
        for item in items:
            by_rule.setdefault((item["scope"], item["rule"]), []).append(item)
        suite = ET.SubElement(suites, "testsuite", name=result.metadata.get("source", "policy"))
        suite_failures = suite_skipped = 0
        for rule in result.rules:
            scope = f"{rule.scope}/{rule.location or 'local'}"
            case = ET.SubElement(suite, "testcase", classname=scope, name=f"{rule.position:04d} {rule.name}")
            relevant = [i for i in by_rule.get((scope, rule.name), []) if RANK.get(i["severity"], 9) <= threshold]
            open_items = [i for i in relevant if not i["waiver"]]
            if open_items:
                suite_failures += 1
                failure = ET.SubElement(case, "failure", type=open_items[0]["severity"],
                                        message=f"{len(open_items)} unwaived item(s) at or above {fail_on}")
                failure.text = "\n".join(f"[{i['severity']}] {i['name']}: {i['message']}" for i in open_items)
            elif relevant:
                suite_skipped += 1
                ET.SubElement(case, "skipped", message="accepted risk: " + ", ".join(sorted({i["waiver"] for i in relevant})))
        suite.set("tests", str(len(result.rules)))
        suite.set("failures", str(suite_failures))
        suite.set("skipped", str(suite_skipped))
        suite.set("errors", "0")
        total, failures, skipped = total + len(result.rules), failures + suite_failures, skipped + suite_skipped
    errors = 0
    for target, checks in flow_suites:
        suite = ET.SubElement(suites, "testsuite", name=f"Traffic tests · {target}", tests=str(len(checks)), skipped="0")
        failed = broken = 0
        for check in checks:
            case = ET.SubElement(suite, "testcase", classname=f"{check.scope}/{check.rulebase}", name=check.name)
            if check.status != "pass":
                is_error = check.status == "error"
                broken += int(is_error)
                failed += int(not is_error)
                ET.SubElement(case, "error" if is_error else "failure", type=check.status,
                              message=check.reason).text = (
                    f"Expected {check.expect_action} {check.expect_rule}\nObserved {check.action} {check.rule}")
        suite.set("failures", str(failed))
        suite.set("errors", str(broken))
        total, failures, errors = total + len(checks), failures + failed, errors + broken
    suites.set("errors", str(errors))
    suites.set("tests", str(total))
    suites.set("failures", str(failures))
    suites.set("skipped", str(skipped))
    return suites


def write_junit(results: Iterable, path, fail_on: str = "High", flow_suites=()) -> Path:
    path = Path(path)
    tree = ET.ElementTree(to_junit(list(results), fail_on, flow_suites))
    ET.indent(tree)
    tree.write(path, encoding="utf-8", xml_declaration=True)
    return path
