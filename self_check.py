"""Offline runtime check for a packaged desktop distribution."""
import json
import tempfile
from pathlib import Path

from policy_core import RuleLike, analyze
from reporting import export_audit_bundle


def run(app_class, output):
    app = None
    try:
        app = app_class(load_settings=False)
        app.withdraw()
        sample = RuleLike(name="self-check", position=1, action="allow", fromzone=["trust"], tozone=["untrust"],
            source=["any"], destination=["any"], application=["any"], service=["any"], source_user=["any"],
            url_category=["any"], schedule=None, log_setting=None, log_start=False, log_end=True,
            profile_setting=None, disabled=False, negate_source=False, negate_destination=False, location="local")
        result = analyze([sample], source="offline self-check")
        app._apply_result(result)
        app.update_idletasks()
        if not app.findings_tree.get_children():
            raise RuntimeError("Findings view did not populate")
        with tempfile.TemporaryDirectory(prefix="panos-self-check-") as temporary:
            folder = export_audit_bundle(result, temporary)
            if not (folder / "analysis.xlsx").is_file():
                raise RuntimeError("Workbook export did not complete")
        Path(output).write_text(json.dumps({"status": "passed", "checks": ["Tk startup", "analysis", "findings view", "audit export"]}), encoding="utf-8")
        return 0
    except Exception as exc:
        Path(output).write_text(json.dumps({"status": "failed", "error": str(exc)}), encoding="utf-8")
        return 1
    finally:
        if app is not None:
            app.destroy()
