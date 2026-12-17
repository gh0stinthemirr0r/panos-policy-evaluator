"""Human-review workbook and executive PDF alongside a machine-readable audit bundle."""
from integrity import sha256_file
import json
import os
import tempfile
from dataclasses import asdict
from pathlib import Path

from policy_core import export_bundle, spreadsheet_safe, Finding, Proposal


def _sheets(result):
    from review_queue import REVIEW_COLUMNS, review_rows
    sheets = [
        ("Overview", ["Metric", "Value"], [{"Metric": k, "Value": v} for k, v in result.metadata.items()] +
         [{"Metric": "Warning", "Value": w} for w in result.warnings]),
        ("Review Queue", list(REVIEW_COLUMNS), review_rows(result)),
        ("Findings", list(Finding.__dataclass_fields__), [asdict(f) for f in result.findings]),
        ("Rules", list(result.rules[0].to_row()) if result.rules else ["Name", "Action"], [r.to_row() for r in result.rules]),
        ("Merge Candidates", list(Proposal.__dataclass_fields__), [asdict(p) for p in result.merges]),
    ]
    report = getattr(result, "hygiene", None)
    if report is not None:
        from hygiene import HygieneItem, TagEntry
        from report_html import compliance_matrix
        scores = [{"Metric": f"Score: {k}", "Value": v} for k, v in report.scores.items()]
        scores += [{"Metric": "Grade", "Value": report.grade}]
        scores += [{"Metric": k.replace("_", " "), "Value": v} for k, v in report.density.items()]
        if report.trend:
            scores += [{"Metric": f"Trend: {k}", "Value": v} for k, v in report.trend.items()]
        matrix = compliance_matrix(report)
        sheets += [
            ("Hygiene", list(HygieneItem.__dataclass_fields__), [asdict(i) for i in report.items]),
            ("Tag Catalog", list(TagEntry.__dataclass_fields__), [asdict(t) for t in report.tags]),
            ("Policy Density", ["Metric", "Value"], scores),
            ("Compliance", ["framework", "control", "title", "severity", "rules", "items", "waived"], matrix),
        ]
    if getattr(result, "changes", None):
        from compare import CHANGE_COLUMNS, change_rows
        sheets.append(("Changes", list(CHANGE_COLUMNS), change_rows(result.changes)))
    waivers = getattr(result, "waivers", None)
    if waivers:
        columns = ["id", "matched", "owner", "approved_by", "ticket", "expires", "rule", "scope", "code", "item_id",
                   "justification", "created", "created_by"]
        sheets.append(("Accepted Risk", columns, waivers.get("waivers") or []))
    provenance = getattr(result, "provenance", None)
    if provenance and provenance.get("collection"):
        columns = ["at", "scope", "transport", "operation", "target", "duration_ms", "bytes", "status", "detail"]
        sheets.append(("Collection Log", columns, provenance["collection"]))
    return sheets


def write_workbook(result, path):
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    workbook = Workbook()
    workbook.remove(workbook.active)
    for name, fields, rows in _sheets(result):
        sheet = workbook.create_sheet(name)
        sheet.append(fields)
        for row in rows:
            sheet.append([spreadsheet_safe(row.get(key)) for key in fields])
        sheet.freeze_panes = "A2"
        sheet.auto_filter.ref = sheet.dimensions
        for cell in sheet[1]:
            cell.fill = PatternFill("solid", fgColor="1E293B")
            cell.font = Font(color="FFFFFF", bold=True)
            cell.alignment = Alignment(vertical="center")
        sheet.row_dimensions[1].height = 26
        for index, field in enumerate(fields, 1):
            width = min(70, max(14, len(field) + 2, *(min(70, len(str(r.get(field, "")))) for r in rows[:100])))
            sheet.column_dimensions[get_column_letter(index)].width = width
        for row_index, row in enumerate(sheet.iter_rows(min_row=2), 2):
            sheet.row_dimensions[row_index].height = 45
            for cell in row:
                cell.alignment = Alignment(wrap_text=True, vertical="top")
                if row_index % 2 == 0:
                    cell.fill = PatternFill("solid", fgColor="EFF6FF")
    workbook.save(path)


def export_audit_bundle(result, directory, pdf=True):
    """Audit bundle plus analysis.xlsx (and executive_summary.pdf when reportlab is available)."""
    destination = Path(directory)
    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".audit-", dir=destination) as temporary:
        try:
            bundle = export_bundle(result, temporary, pdf=pdf)
        except ImportError:
            bundle = export_bundle(result, temporary)
        write_workbook(result, bundle / "analysis.xlsx")
        manifest = {p.name: sha256_file(p)
                    for p in sorted(bundle.iterdir()) if p.name != "manifest.json"}
        (bundle / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        final = destination / bundle.name
        os.replace(bundle, final)
        return final
