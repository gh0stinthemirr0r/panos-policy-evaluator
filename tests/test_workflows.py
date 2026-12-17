import hashlib
import json
import time

import pytest

from policy_core import analyze
from policy_cli import main
from reporting import export_audit_bundle
from test_policy_core import rule, write_csv


def test_workbook_cells_and_manifest(tmp_path):
    from openpyxl import load_workbook
    output = export_audit_bundle(analyze([rule(name="=1+1", hits_total=None)]), tmp_path)
    workbook = load_workbook(output / "analysis.xlsx")
    assert workbook.sheetnames == ["Overview", "Review Queue", "Findings", "Rules", "Merge Candidates", "Hygiene", "Tag Catalog", "Policy Density", "Compliance"]
    sheet = workbook["Rules"]
    headers = [cell.value for cell in sheet[1]]
    assert sheet.cell(2, headers.index("Name") + 1).value == "'=1+1"
    assert sheet.cell(2, headers.index("Name") + 1).data_type != "f"
    assert sheet.cell(2, headers.index("Rule Usage Hit Count") + 1).value is None
    assert sheet.freeze_panes == "A2"
    workbook.close()
    manifest = json.loads((output / "manifest.json").read_text())
    assert "analysis.xlsx" in manifest
    for filename, digest in manifest.items():
        assert hashlib.sha256((output / filename).read_bytes()).hexdigest() == digest


def test_empty_workbook(tmp_path):
    assert (export_audit_bundle(analyze([]), tmp_path) / "analysis.xlsx").exists()


def test_cli_severity_exit_codes_and_artifacts(tmp_path, capsys):
    policy = write_csv(tmp_path / "input.csv", [rule(source=["any"], destination=["any"], application=["any"]).to_row()])
    assert main(["--csv", str(policy), "--output", str(tmp_path / "out"), "--fail-on", "High"]) == 2
    response = json.loads(capsys.readouterr().out)
    assert response["threshold_exceeded"] is True
    assert main(["--csv", str(policy), "--output", str(tmp_path / "out")]) == 0


def test_cli_validation_failure(tmp_path, capsys):
    assert main(["--csv", str(tmp_path / "missing.csv")]) == 1
    assert "Evaluation failed" in capsys.readouterr().err


@pytest.fixture(scope="module")
def app():
    import evaluator
    from unittest.mock import patch
    # One Tcl interpreter per process avoids Windows Store Python reinitialization failures.
    with patch.object(evaluator, "read_conf", return_value={}):
        root = evaluator.App()
    root.withdraw()
    with patch.object(evaluator.messagebox, "showerror", side_effect=lambda *args: pytest.fail(str(args))):
        yield root
    for timer in root.tk.call("after", "info"):
        root.after_cancel(timer)
    root.destroy()


def test_gui_findings_filters_detail_and_empty_result(app):
    app._apply_result(analyze([rule(name="broad", source=["any"], destination=["any"], application=["any"])]))
    app.severity_var.set("High")
    items = app.findings_tree.get_children()
    assert len(items) == 1
    app.findings_tree.selection_set(items[0])
    app.show_finding()
    assert "Recommended review" in app.finding_detail.get("1.0", "end")
    app.search_var.set("does-not-exist")
    assert not app.findings_tree.get_children() and not app.tree.get_children()
    app.search_var.set("")
    app._apply_result(analyze([]))
    assert "0 rules" in app.metrics_var.get()


def test_gui_background_csv_analysis(app, tmp_path):
    path = write_csv(tmp_path / "p.csv", [rule().to_row()])
    app.mode_var.set("CSV Import")
    app.csv_file_var.set(str(path))
    app.run_analyze()
    deadline = time.monotonic() + 5
    while app._busy and time.monotonic() < deadline:
        app.update()
        time.sleep(0.01)
    assert not app._busy
    assert app.result.metadata["rule_count"] == 1


def test_configuration_never_persists_key(tmp_path):
    from evaluator import read_conf, write_conf
    path = tmp_path / "config.json"
    write_conf(str(path), {"api_key": "sensitive-example", "vsys": "vsys2"})
    assert read_conf(str(path)) == {"vsys": "vsys2"}
    assert "sensitive-example" not in path.read_text()
