"""The review queue stays scoped, traceable, reproducible and safe to export."""
import csv
import json
import os
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from config_reader import ConfigXMLReader
from estate import EstateResult, ScopeResult, analyze_estate
from policy_core import Finding, analyze
from review_queue import (
    ESTATE_REVIEW_COLUMNS, REVIEW_COLUMNS, estate_review_rows, review_rows, review_ticket,
    write_estate_queue, write_review_csv,
)


@pytest.fixture
def audit():
    path = Path(__file__).parent / "fixtures" / "firewall_config.xml"
    return analyze_estate(ConfigXMLReader(path), "lab").scopes[0].result


def test_active_findings_and_hygiene_are_grouped_and_traceable(audit):
    rows = review_rows(audit)
    assert json.loads(json.dumps(rows)) == rows
    assert [r["rank"] for r in rows] == list(range(1, len(rows) + 1))
    assert sum(r["active"] for r in rows) == len(audit.findings) + len(audit.hygiene.items)
    row = next(r for r in rows if r["rule"] == "allow-all-v4")
    assert tuple(row) == REVIEW_COLUMNS
    assert row["hits"] is None and row["new"] is None
    assert "SEC007" in row["issues"] and "Unknown usage" in row["issues"]
    assert "owner:web" in row["tags"]
    ticket = review_ticket(row, audit.metadata)
    assert audit.metadata["snapshot_sha256"] in ticket and audit.metadata["source"] in ticket
    assert "unknown usage" in ticket and "no comparable baseline" in ticket
    assert "SEC007" in ticket and row["item_ids"] in ticket and row["evidence"] in ticket


def test_identical_names_positions_and_different_rulebases_stay_separate(audit):
    base = audit.rules[0]
    rules = [replace(base, scope="ops/west", location="post", hits_total=0),
             replace(base, scope="ops/west", location="pre", hits_total=None),
             replace(base, scope="other", location=None, hits_total=34)]
    result = analyze(rules, hygiene=False)
    rows = {row["scope"]: row for row in review_rows(result)}
    assert {k: r["hits"] for k, r in rows.items()} == {"ops/west/post": 0, "ops/west/pre": None, "other/local": 34}
    assert "Unknown usage" in rows["ops/west/pre"]["issues"]
    assert "Unknown usage" not in rows["ops/west/post"]["issues"]
    assert "Zero observed hits" in rows["ops/west/post"]["issues"]
    assert "0 observed hits" in review_ticket(rows["ops/west/post"], {})
    assert "Zero observed hits" not in rows["other/local"]["issues"]


def test_accepted_items_excluded_from_counts_order_actions_and_new(audit):
    selected = "allow-ssh-mgmt"
    matches = [i for i in audit.findings + audit.hygiene.items if i.rule == selected]
    keep = next(i for i in matches if i.severity == "Info")
    for i in matches:
        if i is not keep:
            i.waiver = "W-1"
    audit.changes = {"hygiene": [{"change": "new", "id": i.id} for i in audit.hygiene.items]}
    row = next(r for r in review_rows(audit) if r["rule"] == selected)
    assert row["new"] == 0 and row["severity"] == "Info"
    assert row["active"] == 1 and row["accepted"] == len(matches) - 1
    assert row["waiver_ids"] == "W-1" and row["item_ids"] == keep.id
    assert row["next_steps"] == keep.recommendation
    keep.waiver = "W-2"
    assert selected not in {row["rule"] for row in review_rows(audit)}


def test_overlapping_check_actions_are_consolidated_but_evidence_is_retained(audit):
    row = next(r for r in review_rows(audit) if r["rule"] == "allow-ssh-mgmt")
    assert "NIST-SI-3" in row["evidence"] and "SEC006" in row["evidence"]
    assert "No security profile" in row["issues"]
    assert row["next_steps"].count("Verify effective threat inspection") == 1
    assert len(row["next_steps"].splitlines()) < row["active"]


def test_rank_highest_severity_then_new_at_severity_then_counts_and_position(audit):
    result = analyze(audit.rules[:6], hygiene=False)
    result.findings = []
    result.changes = {"findings": []}

    def issue(index, severity, new=False):
        rule = result.rules[index]
        item_id = str(len(result.findings))
        result.findings.append(Finding(item_id, severity, f"Issue {item_id}", rule.name, rule.position,
                                       f"{rule.scope}/local", "same evidence", "Determine ownership."))
        if new:
            result.changes["findings"].append({"change": "new", "id": item_id})

    issue(0, "High")
    issue(1, "High")
    issue(2, "High")
    issue(2, "Low", new=True)
    issue(3, "High")
    issue(3, "High")
    issue(4, "High", new=True)
    issue(5, "Critical")
    rows = review_rows(result)
    assert [r["position"] for r in rows] == [6, 5, 4, 3, 1, 2]
    assert rows[2]["next_steps"] == "Determine ownership."
    assert rows[2]["evidence"].count("same evidence") == 1
    assert rows[3]["new"] == 1 and rows[3]["new_at_severity"] == 0
    result.findings.reverse()
    result.rules.reverse()
    assert review_rows(result) == rows
    result.changes["source_mismatch"] = True
    rows = review_rows(result)
    assert [r["position"] for r in rows] == [6, 4, 3, 1, 2, 5]
    assert all(r["new"] is None and "· new" not in r["issues"] for r in rows)


def test_csv_empty_and_spreadsheet_safe(tmp_path, audit):
    path = tmp_path / "review_queue.csv"
    write_review_csv(analyze([], hygiene=False), path)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        assert list(csv.reader(stream)) == [list(REVIEW_COLUMNS)]
    result = analyze([replace(audit.rules[0], name="=2+2", tags=["+unsafe"])], hygiene=False)
    result.findings[0].recommendation = "@unsafe"
    write_review_csv(result, path)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        row, = csv.DictReader(stream)
    assert row["rule"] == "'=2+2" and row["tags"] == "'+unsafe"
    assert row["next_steps"].startswith("'@unsafe")
    assert row["hits"] == "" and row["new"] == ""
    assert result.rules[0].name == "=2+2"


def test_estate_queue_reranks_across_sources_without_merging_similarly_named_rules(audit, tmp_path):
    # Two inputs can legitimately reuse a name, position and scope label.
    rules = [replace(audit.rules[0], source=["any"], application=["any"]), audit.rules[1]]
    east = analyze(rules, hygiene=False, source="=east")
    west = analyze(rules, hygiene=False, source="west")
    west.changes = {"findings": [{"change": "new", "id": f.id} for f in west.findings]}
    estate = EstateResult("lab", {}, "config", [
        ScopeResult("+east", ["local"], east),
        ScopeResult("missing", ["local"], error="offline"),
        ScopeResult("west", ["local"], west),
    ])
    rows = estate_review_rows(estate)
    assert len(rows) == 4
    assert [r["rank"] for r in rows] == [1, 2, 3, 4]
    assert [r["input_scope"] for r in rows] == ["west", "+east", "west", "+east"]
    assert [r["scope_rank"] for r in rows] == [1, 1, 2, 2]
    assert all(r["scope"] == "vsys1/local" for r in rows)
    assert [r["rank"] for r in review_rows(east)] == [1, 2]
    estate.scopes.reverse()
    assert rows == estate_review_rows(estate)
    path = tmp_path / "review_queue.csv"
    write_estate_queue(estate, path)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        assert tuple(reader.fieldnames) == ESTATE_REVIEW_COLUMNS
        exported = list(reader)
    assert exported[1]["input_scope"] == "'+east" and exported[1]["source"] == "'=east"
    assert exported[1]["rank"] == "2" and exported[1]["scope_rank"] == "1"


def test_estate_queue_with_no_successful_scopes_is_header_only(tmp_path):
    failed = EstateResult("lab", {}, "config", [ScopeResult("unavailable", [], error="no data")])
    path = tmp_path / "review_queue.csv"
    write_estate_queue(failed, path)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        assert list(csv.reader(stream)) == [list(ESTATE_REVIEW_COLUMNS)]


@pytest.fixture
def review_page(tmp_path):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication, QWidget
    from evaluator_qt import style_scrollbars, style_table
    from qt_review import ReviewPage

    app = QApplication.instance() or QApplication([])
    host = QWidget()
    host.output_dir = str(tmp_path)
    host.opened, host.notices = [], []
    host.open_rule = lambda scope, name: host.opened.append((scope, name))
    host.notify = lambda *args: host.notices.append(args)
    page = ReviewPage(host, QWidget(), style_table, style_scrollbars)
    yield page
    host.close()
    app.processEvents()


def test_view_search_drill_down_ticket_and_filtered_csv(review_page, audit, monkeypatch, tmp_path):
    import qt_review

    page = review_page
    assert not page.open_button.isEnabled() and not page.export_button.isEnabled()
    page.set_result(audit)
    assert page.table.model().rowCount() == len(page.rows)
    page.search.setText("owner:web SEC007")
    page.apply_filters()
    assert page.model.rowCount() == 1 and "allow-all-v4" in page.detail.toPlainText()
    page.open_button.click()
    assert page.mw.opened == [("vsys1/local", "allow-all-v4")]
    copied = []
    monkeypatch.setattr(qt_review, "QApplication", SimpleNamespace(clipboard=lambda: SimpleNamespace(setText=copied.append)))
    page.copy_button.click()
    assert len(copied) == 1 and "SEC007" in copied[0]
    path = tmp_path / "displayed.csv"
    monkeypatch.setattr(qt_review.QFileDialog, "getSaveFileName", lambda *args: (str(path), ""))
    page.export_button.click()
    with path.open(encoding="utf-8-sig", newline="") as stream:
        row, = csv.DictReader(stream)
    assert row["rule"] == "allow-all-v4" and int(row["rank"]) == page.model.rows[0]["rank"]
    page.severity_combo.setCurrentText("Info")
    assert page.model.rowCount() == 0 and not page.export_button.isEnabled()
    assert not page.open_button.isEnabled() and not page.copy_button.isEnabled()


def test_view_baseline_refresh_sort_usage_filter_and_escaping(review_page, audit):
    from PySide6.QtCore import Qt

    page = review_page
    result = analyze([replace(audit.rules[0], name="<b>literal</b>", hits_total=0), audit.rules[1]], hygiene=False)
    issue = next(f for f in result.findings if f.category == "Zero observed hits")
    result.changes = {"findings": [{"change": "new", "id": issue.id}]}
    page.set_result(result)
    assert not page.table.isColumnHidden(4)
    page.table.horizontalHeader().setSortIndicator(0, Qt.DescendingOrder)
    assert page.model.rows[0]["rank"] == 2
    page.filter_combo.setCurrentText("New since baseline")
    assert page.model.rowCount() == 1
    assert "<b>literal</b>" in page.detail.toPlainText()
    result.changes = None
    page.set_result(result)
    assert page.table.isColumnHidden(4) and page.model.rowCount() == 2
    page.filter_combo.setCurrentText("Unknown usage")
    assert page.model.rowCount() == 1 and page.model.rows[0]["hits"] is None
    page.filter_combo.setCurrentText("Zero hits")
    assert page.model.rowCount() == 1 and page.model.rows[0]["hits"] == 0
    page.set_result(None)
    assert not page.model.rowCount() and not page.copy_button.isEnabled()
