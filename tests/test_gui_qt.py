"""Drive the PySide6 desktop window offscreen through the 5.x workflows (no device, nothing persisted)."""
import os
import time
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication  # noqa: E402

import evaluator_qt as eq  # noqa: E402
from estate import export_estate  # noqa: E402
from policy_trace import load_suite  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def app():
    application = QApplication.instance() or QApplication([])
    yield application


def wait_until(predicate, timeout=60):
    deadline = time.monotonic() + timeout
    while not predicate():
        QApplication.processEvents()
        if time.monotonic() > deadline:
            raise AssertionError("timed out waiting for the desktop app")
        time.sleep(0.01)


@pytest.fixture
def window(app, tmp_path):
    win = eq.MainWindow(load_settings=False)
    win.output_dir = str(tmp_path)
    win.config_file = str(FIXTURES / "firewall_config.xml")
    win.set_mode("config")
    yield win
    win.close()
    QApplication.processEvents()


def analyze_config(window):
    window.run_analyze()
    wait_until(lambda: not window._busy)
    assert window.estate is not None, "analysis did not produce a result"


def test_demo_trace_skip_restore_and_clear(window, monkeypatch):
    state = window._conf_data()
    window.demo()
    lab = window.traffic_page
    assert window.config_file == state["config_file"] and window.mode == state["mode"]
    assert lab.trace.action == "allow" and lab.trace.rule == "allow-svc-group"
    assert window.review_page.rows and lab.skip.isEnabled()
    lab.skip.click()
    assert lab.trace.rule == "allow-443-only" and not lab.add.isEnabled()
    assert lab.actual.rule == "allow-svc-group" and lab.trace.steps[-2].status == "excluded"
    lab.focus.setChecked(True)
    assert [step.status for step in lab.model.rows] == ["excluded", "match"]
    lab.undo.click()
    assert not lab.trace.exclude and lab.model.rowCount() == 1
    lab.fields["application"].setText("web-browsing")
    assert not lab.trace and not lab.copy.isEnabled()
    lab.run_button.click()
    assert lab.trace.status == "uncertain"
    lab.fields["source"].setText("not an address")
    lab.run_button.click()
    assert lab.trace is None and "source" in lab.summary.text()
    window.trace_rule(window._find_rule("vsys1/local", "allow-svc-group"))
    assert lab.fields["application"].text() == "" and lab.fields["source"].text().startswith("10.1.1.")
    lab.run_trace()
    assert lab.trace and lab.trace.status == "uncertain"
    window.select_scope(1)
    assert lab.trace is None and lab.keys == [("vsys2", "local")]
    window._clear_results()
    assert not lab.run_button.isEnabled() and not window.review_page.rows


def test_flow_suite_async_save_and_switch_scope(window, tmp_path, monkeypatch):
    window.demo()
    lab = window.traffic_page
    lab.switch("suite")
    lab.run_tests.click()
    wait_until(lambda: not lab.running)
    assert [c.status for c in lab.checks] == ["pass"] * 3
    lab.tests.selectRow(2)
    lab.open_case.click()
    assert window.scope_index == 1 and lab.trace.rule == "v2-allow-shared"
    assert len(lab.checks) == 3
    lab.switch("suite")
    lab.tests.selectRow(1)
    lab.remove.click()
    assert len(lab.cases) == 2 and lab.dirty and not lab.checks
    path = tmp_path / "suite.json"
    monkeypatch.setattr(eq.QFileDialog, "getSaveFileName", staticmethod(lambda *a: (str(path), "")))
    lab.save.click()
    assert not lab.dirty and load_suite(path) == lab.cases
    monkeypatch.setattr(eq.QFileDialog, "getOpenFileName", staticmethod(lambda *a: (str(eq.EXAMPLES / "flows.json"), "")))
    lab.load.click()
    assert len(lab.cases) == 3
    window.demo()
    lab.evaluate()
    window.demo()  # a pending run cannot be replaced by another demo
    wait_until(lambda: not lab.running)
    assert lab.checks[0].status == "pass"


def test_modified_report_preserves_current_result(window, tmp_path, monkeypatch):
    window.demo()
    estate = window.estate
    folder = export_estate(estate, tmp_path)
    (folder / "01_vsys1" / "review_queue.csv").write_text("changed")
    opened = []
    monkeypatch.setattr(eq.QFileDialog, "getExistingDirectory", staticmethod(lambda *a: str(folder)))
    monkeypatch.setattr(eq.DetailDialog, "exec", lambda self: opened.append(self.windowTitle()))
    window.open_report()
    wait_until(lambda: not window._busy)
    assert opened == ["Report integrity"] and window.estate is estate


def test_add_case_from_trace_and_run_expectation(window):
    window.demo()
    lab = window.traffic_page
    lab.new_suite()
    assert not lab.cases and lab.trace.rule == "allow-svc-group"

    def accept():
        dialog = QApplication.activeModalWidget()
        if dialog:
            button = dialog.findChild(eq.PrimaryPushButton)
            if button:
                button.click()
            if dialog.isVisible():
                dialog.reject()

    eq.QTimer.singleShot(50, accept)
    lab.add.click()
    assert len(lab.cases) == 1 and lab.dirty and lab.cases[0].expect_rule == lab.trace.rule
    lab.run_tests.click()
    wait_until(lambda: not lab.running)
    assert lab.checks[0].status == "pass"


def test_saved_waivers_survive_opening_with_empty_register(window, tmp_path, monkeypatch):
    window.demo()
    item = next(i for i in window.result.hygiene.items if i.code == "SEC007")
    window.register.add(eq.waiver_for(item, "hygiene", justification="Accepted in the original report", owner="example"))
    window._reapply_waivers()
    waiver = item.waiver
    assert waiver
    folder = export_estate(window.estate, tmp_path)
    window.register = eq.WaiverRegister()
    monkeypatch.setattr(eq.QFileDialog, "getExistingDirectory", staticmethod(lambda *args: str(folder)))
    window.open_report()
    wait_until(lambda: not window._busy)
    assert window.result.metadata["loaded_from"]
    assert next(i for i in window.result.hygiene.items if i.code == "SEC007").waiver == waiver
    assert "Accepted in the original report" in window._waiver_html(waiver)


def test_configuration_file_analysis_populates_every_view(window):
    analyze_config(window)
    assert [s.scope for s in window.estate.scopes] == ["vsys1", "vsys2"]
    assert window.scopes_page.table.rowCount() == 2
    window.select_scope(0)
    assert window.dashboard_page.issues.rowCount() > 0
    assert window.findings_page.table.columnCount() == 7
    statuses = {window.findings_page.table.item(r, 1).text() for r in range(window.findings_page.table.rowCount())}
    assert statuses == {"open"}
    assert any(s.shadowed_rule == "deny-range" for s in window.result.shadows)
    assert len(window._shortcuts) >= 8


def test_dashboard_drill_down(window):
    analyze_config(window)
    window.drill_finding_severity("High")
    assert window.findings_page.severity_combo.currentText() == "High"
    window.drill_dimension("Security")
    assert window.hygiene_page.mode == "lint" and window.hygiene_page.search.text() == "Security"
    window.drill_dimension("Shadow")
    assert window.findings_page.search.text() == "covers this rule"


def test_accept_and_revoke_risk(window, monkeypatch):
    analyze_config(window)
    window.select_scope(0)
    item = next(i for i in window.result.hygiene.items if i.code == "SEC007")

    def fake_dialog(waiver, title, context=""):
        waiver.justification, waiver.owner = "Legacy catch-all pending redesign", "web-team"
        return waiver.validate()
    monkeypatch.setattr(window, "_edit_waiver_dialog", fake_dialog)
    window.accept_risk("hygiene", item)
    assert item.waiver and window.result.metadata["waived_hygiene"] == 1
    assert window.risk_page.table.rowCount() == 1
    window.set_hygiene_mode("lint")
    window.hygiene_page.search.setText("allow-all-v4")
    window.apply_hygiene_filters()
    table = window.hygiene_page.items_table
    assert any(table.item(r, 1).text().startswith("accepted") for r in range(table.rowCount()))
    window.hygiene_page.hide_waived.setChecked(True)
    assert all(not table.item(r, 1).text().startswith("accepted") for r in range(table.rowCount()))

    class Yes:
        def __init__(self, *args, **kwargs):
            self.yesButton = type("Button", (), {"setText": lambda *a: None})()

        def exec(self):
            return True
    monkeypatch.setattr(eq, "MessageBox", Yes)
    window.risk_page.table.selectRow(0)
    window.revoke_waiver()
    assert not item.waiver and window.register.waivers[0].revoked


def test_rule_detail_and_menus(window, monkeypatch):
    analyze_config(window)
    window.select_scope(0)
    opened = []
    monkeypatch.setattr(eq.RuleDetailDialog, "exec", lambda self: opened.append(self.as_text()) or 0)
    window.open_rule("vsys1/local", "allow-web-a")
    assert opened and "allow-web-a" in opened[0]
    dialog = eq.RuleDetailDialog(window, window.result, window._find_rule("vsys1/local", "allow-web-grp"))
    html = dialog.viewer.toHtml()
    assert "10.1.0.0/23" in html and "Shadows" in html  # resolved group members (merged) and the relationship
    dialog.close()
    menu = eq.make_menu(window, [(eq.FIF.COPY, "Copy", lambda: None), None, (eq.FIF.VIEW, "Open", lambda: None)])
    assert [a.text() for a in menu.actions() if a.text()] == ["Copy", "Open"]


def test_compare_with_previous_run_and_reopen(window, monkeypatch, tmp_path):
    analyze_config(window)
    folder = export_estate(window.estate, window.output_dir)
    window.compare_with_previous()
    wait_until(lambda: window.changes_page.stats["Added"].value_label.text() != "—")
    assert window.result.changes["identical_snapshot"]
    assert window.changes_page.stats["Added"].value_label.text() == "0"
    window.clear_comparison()
    assert window.result.changes is None
    monkeypatch.setattr(eq.QFileDialog, "getExistingDirectory", staticmethod(lambda *a, **k: str(folder)))
    window.estate = None
    window.open_report()
    wait_until(lambda: window.estate is not None)
    assert [s.scope for s in window.estate.scopes] == ["vsys1", "vsys2"]
