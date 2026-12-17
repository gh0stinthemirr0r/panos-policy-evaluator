"""Executive summary PDF for management and audit review (reportlab, no network access)."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
from xml.sax.saxutils import escape

from app_info import APP_NAME, APP_VERSION
from report_html import SEVERITIES, compliance_matrix

INK = "#1F2328"
MUTED = "#57606A"
LINE = "#D0D7DE"
ACCENT = "#C25E00"
TONES = {"good": "#1A7F37", "warn": "#9A6700", "bad": "#CF222E", "muted": "#8C959F"}
SEV_COLORS = {"Critical": "#A40E26", "High": "#CF222E", "Medium": "#9A6700", "Low": "#0969DA", "Info": "#8C959F"}


def _tone(score: Optional[float]) -> str:
    if score is None:
        return "muted"
    return "good" if score >= 80 else "warn" if score >= 60 else "bad"


def _fmt(score: Optional[float]) -> str:
    return "N/A" if score is None else f"{score:.0f}"


class _Builder:
    def __init__(self):
        from reportlab.lib import colors
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        self.colors = colors
        base = getSampleStyleSheet()
        self.styles = {
            "title": ParagraphStyle("title", parent=base["Title"], fontSize=22, leading=26, textColor=colors.HexColor(INK),
                                    alignment=0, spaceAfter=4),
            "h1": ParagraphStyle("h1", parent=base["Heading1"], fontSize=15, leading=19, textColor=colors.HexColor(ACCENT),
                                 spaceBefore=12, spaceAfter=6),
            "h2": ParagraphStyle("h2", parent=base["Heading2"], fontSize=11.5, leading=15, textColor=colors.HexColor(INK),
                                 spaceBefore=10, spaceAfter=4),
            "body": ParagraphStyle("body", parent=base["BodyText"], fontSize=9, leading=12, textColor=colors.HexColor(INK)),
            "muted": ParagraphStyle("muted", parent=base["BodyText"], fontSize=8, leading=10.5, textColor=colors.HexColor(MUTED)),
            "cell": ParagraphStyle("cell", parent=base["BodyText"], fontSize=7.6, leading=9.4, textColor=colors.HexColor(INK)),
            "kpi": ParagraphStyle("kpi", parent=base["BodyText"], fontName="Helvetica-Bold", fontSize=15, leading=18,
                                  textColor=colors.HexColor(INK)),
        }

    def p(self, text, style="body", color: Optional[str] = None):
        from reportlab.platypus import Paragraph
        content = escape("" if text is None else str(text))
        if color:
            content = f'<font color="{color}">{content}</font>'
        return Paragraph(content, self.styles[style])

    def table(self, headers: Sequence[str], rows: List[Sequence[Any]], widths: Sequence[float], max_rows: int = 40,
              severity_column: Optional[int] = None):
        from reportlab.platypus import Table, TableStyle
        colors = self.colors
        data = [[self.p(h, "cell", "#FFFFFF") for h in headers]]
        for row in rows[:max_rows]:
            cells = []
            for index, value in enumerate(row):
                color = SEV_COLORS.get(str(value)) if index == severity_column else None
                cells.append(self.p(value, "cell", color))
            data.append(cells)
        if len(rows) > max_rows:
            data.append([self.p(f"… {len(rows) - max_rows} more rows in the HTML report and workbook", "cell")] +
                        [self.p("", "cell") for _ in headers[1:]])
        table = Table(data, colWidths=widths, repeatRows=1)
        table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#24292F")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F6F8FA")]),
            ("LINEBELOW", (0, 0), (-1, -1), 0.25, colors.HexColor(LINE)),
            ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        return table

    def kpis(self, items: Sequence[tuple], width: float):
        from reportlab.platypus import Table, TableStyle
        colors = self.colors
        cells = []
        for label, value, tone in items:
            cells.append([self.p(value, "kpi", TONES.get(tone) if tone else None), self.p(label.upper(), "muted")])
        table = Table([cells], colWidths=[width / len(items)] * len(items))
        table.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor(LINE)),
                                   ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor(LINE)),
                                   ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                   ("LEFTPADDING", (0, 0), (-1, -1), 8), ("TOPPADDING", (0, 0), (-1, -1), 6),
                                   ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
        return table

    def score_bars(self, scores: Dict[str, Optional[float]], width: float):
        from reportlab.graphics.shapes import Drawing, Rect, String
        names = [k for k in scores if k != "overall"]
        row, label_width, value_width = 15, 80, 36
        drawing = Drawing(width, row * len(names) + 4)
        drawing.hAlign = "LEFT"
        bar_width = width - label_width - value_width - 10
        for index, name in enumerate(names):
            y = drawing.height - (index + 1) * row
            value = scores[name]
            drawing.add(String(0, y + 3, name.title(), fontName="Helvetica", fontSize=8, fillColor=self.colors.HexColor(INK)))
            drawing.add(Rect(label_width, y + 2, bar_width, 8, fillColor=self.colors.HexColor("#EAEEF2"),
                             strokeColor=self.colors.HexColor(LINE), strokeWidth=0.3))
            if value is not None:
                drawing.add(Rect(label_width, y + 2, bar_width * max(0.0, min(100.0, value)) / 100, 8,
                                 fillColor=self.colors.HexColor(TONES[_tone(value)]), strokeWidth=0))
            drawing.add(String(label_width + bar_width + 8, y + 3, _fmt(value), fontName="Helvetica-Bold", fontSize=8,
                               fillColor=self.colors.HexColor(TONES[_tone(value)])))
        return drawing

    def severity_bar(self, counts: Dict[str, int], width: float):
        from reportlab.graphics.shapes import Drawing, Rect, String
        total = sum(counts.values())
        width -= 8
        drawing = Drawing(width, 26)
        drawing.hAlign = "LEFT"
        x = 0.0
        for severity in SEVERITIES:
            count = counts.get(severity, 0)
            if not count or not total:
                continue
            segment = width * count / total
            drawing.add(Rect(x, 12, segment, 10, fillColor=self.colors.HexColor(SEV_COLORS[severity]), strokeWidth=0))
            x += segment
        legend = "   ".join(f"{s} {counts.get(s, 0)}" for s in SEVERITIES if counts.get(s))
        drawing.add(String(0, 0, legend or "No items", fontName="Helvetica", fontSize=7.5, fillColor=self.colors.HexColor(MUTED)))
        return drawing


def _scope_story(b: _Builder, result, width: float, compact: bool = False) -> List[Any]:
    from reportlab.platypus import Spacer
    report = getattr(result, "hygiene", None)
    metadata = result.metadata
    waivers = getattr(result, "waivers", None) or {}
    changes = getattr(result, "changes", None)
    story: List[Any] = [b.p(f"{metadata.get('source', '')}", "muted"), Spacer(1, 4)]
    high = sum(f.severity == "High" for f in result.findings)
    score = report.scores.get("overall") if report else None
    items = [("Hygiene", f"{_fmt(score)} {report.grade}" if report else "—", _tone(score)),
             ("Rules", str(len(result.rules)), ""), ("Findings", str(len(result.findings)), ""),
             ("High severity", str(high), "bad" if high else ""), ("Merge candidates", str(len(result.merges)), "")]
    if metadata.get("hygiene_score_adjusted") is not None and (metadata.get("waived_findings") or metadata.get("waived_hygiene")):
        items.append(("Risk-adjusted", _fmt(metadata["hygiene_score_adjusted"]), _tone(metadata["hygiene_score_adjusted"])))
    story += [b.kpis(items, width), Spacer(1, 8)]
    if report is not None:
        story += [b.p("Health by dimension", "h2"), b.score_bars(report.scores, width * 0.75)]
        story += [b.p("Hygiene items by severity", "h2"), b.severity_bar(report.severity_breakdown, width)]
    findings = {s: sum(f.severity == s for f in result.findings) for s in SEVERITIES}
    story += [b.p("Findings by severity", "h2"), b.severity_bar(findings, width)]
    from review_queue import review_rows
    queue = review_rows(result)
    if queue:
        story += [b.p(f"Review queue · {len(queue)} rules with open issues", "h2"), b.table(
            ["Rank", "Severity", "Rule", "Open", "Top issue"],
            [(r["rank"], r["severity"], r["rule"], r["active"], r["top_issue"]) for r in queue[:3 if compact else 5]],
            [0.08 * width, 0.12 * width, 0.30 * width, 0.08 * width, 0.42 * width], 5, 1),
            b.p("See review_queue.csv for every ranked rule, supporting evidence and suggested steps.", "muted")]
    if report is not None and report.top_issues:
        story += [b.p("Top issues", "h2"), b.table(
            ["Severity", "Code", "Issue", "Rules", "Example rule"],
            [(i["severity"], i["code"], i["title"], i["count"], i["example_rule"]) for i in report.top_issues],
            [0.12 * width, 0.14 * width, 0.40 * width, 0.08 * width, 0.26 * width], 8 if compact else 15, 0)]
    if report is not None and report.density.get("top_recommendations"):
        story.append(b.p("Recommended focus", "h2"))
        story += [b.p("• " + text) for text in report.density["top_recommendations"]]
    if not compact:
        matrix = compliance_matrix(report)
        if matrix:
            story += [b.p("Compliance control mapping (heuristic)", "h2"), b.table(
                ["Framework", "Control", "Check", "Worst", "Rules", "Accepted"],
                [(r["framework"], r["control"], r["title"], r["severity"], r["rules"], r["waived"]) for r in matrix],
                [0.20 * width, 0.14 * width, 0.36 * width, 0.11 * width, 0.09 * width, 0.10 * width], 20, 3)]
        if changes:
            s = changes["summary"]
            delta = "N/A" if s["score_delta"] is None else f"{s['score_delta']:+.1f}"
            story += [b.p("Changes since baseline", "h2"), b.p(
                f"Since {changes['baseline']['generated_at']}, {s['rules_added']} rules were added, {s['rules_removed']} removed, "
                f"{s['rules_modified']} modified, {s['rules_moved']} moved and {s['rules_renamed']} renamed. "
                f"{s['findings_new']} findings are new and {s['findings_resolved']} resolved. The score change was {delta}.")]
            if s.get("resolution_compared"):
                story.append(b.p(f"{s['rules_with_resolution_changes']} rules reference objects whose resolved values changed."))
            if s.get("escalations"):
                story.append(b.p(f"{s['escalations']} existing items increased in severity or lost a waiver."))
        if waivers.get("waivers"):
            story += [b.p("Accepted risks", "h2"), b.table(
                ["Waiver", "Target", "Owner", "Expires", "Matched", "Justification"],
                [(w["id"], " · ".join(x for x in (w.get("rule"), w.get("code"), w.get("scope")) if x), w.get("owner"),
                  w.get("expires"), w.get("matched"), w.get("justification")) for w in waivers["waivers"]],
                [0.11 * width, 0.22 * width, 0.13 * width, 0.11 * width, 0.08 * width, 0.35 * width], 15)]
        if result.warnings:
            story.append(b.p("Data-quality notices", "h2"))
            story += [b.p("• " + w, "muted") for w in result.warnings[:10]]
    return story


def _evidence_story(b: _Builder, provenance: Optional[Dict[str, Any]], metadata: Optional[Dict[str, Any]]) -> List[Any]:
    story = [b.p("Evidence and method", "h1")]
    if metadata:
        story.append(b.p(f"Snapshot SHA-256 {metadata.get('snapshot_sha256', '')} · engine {metadata.get('engine_version', '')}", "muted"))
        resolution = metadata.get("object_resolution") or {}
        story.append(b.p("Object resolution: " + resolution.get("detail", "literal identities"), "muted"))
    if provenance:
        story.append(b.p(f"Run by {provenance.get('operator')} on {provenance.get('workstation')} with {provenance.get('tool')} "
                         f"{provenance.get('tool_version')}; transport {provenance.get('transport')}; "
                         f"{provenance.get('operations')} read-only operations ({provenance.get('operations_failed')} failed).", "muted"))
        evidence = provenance.get("evidence") or {}
        if evidence:
            story.append(b.p(f"Evidence file {evidence.get('file')} · {evidence.get('bytes')} bytes · SHA-256 {evidence.get('sha256')}", "muted"))
    story.append(b.p("Findings and hygiene items are prompts for review by the rule owner. The evaluator is read-only: it never "
                     "edits, commits or deploys policy. Conclusions are limited to the supplied scope and rulebase; inherited rules, "
                     "default rules, App-ID dependencies and dynamic objects are not resolved, and unknown hit counters are never "
                     "treated as unused.", "muted"))
    return story


def _document(path, title: str):
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.units import inch
    from reportlab.platypus import SimpleDocTemplate

    def decorate(canvas, document):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColorRGB(0.34, 0.38, 0.42)
        canvas.drawString(document.leftMargin, 0.45 * inch, f"{APP_NAME} {APP_VERSION} · {title}")
        canvas.drawRightString(letter[0] - document.rightMargin, 0.45 * inch, f"Page {document.page}")
        canvas.restoreState()
    document = SimpleDocTemplate(str(path), pagesize=letter, leftMargin=0.6 * inch, rightMargin=0.6 * inch,
                                 topMargin=0.6 * inch, bottomMargin=0.75 * inch, title=title, author=APP_NAME,
                                 subject="PAN-OS security policy evaluation")
    return document, decorate, letter[0] - 1.2 * inch


def write_result_pdf(result, path) -> Path:
    """Executive summary for one scope or CSV import."""
    from reportlab.platypus import Spacer
    b = _Builder()
    document, decorate, width = _document(path, "Executive summary")
    story = [b.p("PAN-OS Policy Evaluation", "title"),
             b.p(f"Executive summary · generated {result.metadata.get('generated_at', '')} UTC", "muted"), Spacer(1, 10)]
    story += _scope_story(b, result, width)
    story += _evidence_story(b, getattr(result, "provenance", None), result.metadata)
    document.build(story, onFirstPage=decorate, onLaterPages=decorate)
    return Path(path)


def write_estate_pdf(estate, path) -> Path:
    """Executive summary across every device group / VSYS, then one section per evaluated scope."""
    from reportlab.platypus import PageBreak, Spacer
    b = _Builder()
    document, decorate, width = _document(path, "Estate executive summary")
    device = estate.device or {}
    ok = estate.successful
    scores = [s.result.metadata.get("hygiene_score") for s in ok if s.result.metadata.get("hygiene_score") is not None]
    story = [b.p("PAN-OS Estate Evaluation", "title"),
             b.p(f"{estate.host} · {device.get('model', '')} · PAN-OS {device.get('sw-version', '?')} · {device.get('device_type', '')} · "
                 f"transport {estate.transport} · generated {estate.generated_at} UTC", "muted"), Spacer(1, 10),
             b.kpis([("Scopes", str(len(estate.scopes)), ""), ("Evaluated", str(len(ok)), ""),
                     ("Failed", str(len(estate.scopes) - len(ok)), "bad" if len(ok) < len(estate.scopes) else ""),
                     ("Rules", str(sum(len(s.result.rules) for s in ok)), ""),
                     ("Findings", str(sum(len(s.result.findings) for s in ok)), ""),
                     ("Lowest hygiene", _fmt(min(scores) if scores else None), _tone(min(scores) if scores else None))], width),
             b.p("Scopes", "h1")]
    rows = []
    for scope in estate.scopes:
        if scope.ok:
            r = scope.result
            rows.append((scope.scope, "+".join(scope.rulebases), len(r.rules), len(r.findings),
                         sum(f.severity == "High" for f in r.findings),
                         f"{_fmt(r.metadata.get('hygiene_score'))} {r.metadata.get('hygiene_grade') or ''}", "ok"))
        else:
            rows.append((scope.scope, "+".join(scope.rulebases), "—", "—", "—", "—", f"failed: {scope.error}"))
    story.append(b.table(["Scope", "Rulebases", "Rules", "Findings", "High", "Hygiene", "Status"], rows,
                         [0.22 * width, 0.11 * width, 0.08 * width, 0.10 * width, 0.08 * width, 0.11 * width, 0.30 * width], 200))
    if estate.warnings:
        story.append(b.p("Estate notices", "h2"))
        story += [b.p("• " + w, "muted") for w in estate.warnings[:12]]
    for scope in ok:
        story += [PageBreak(), b.p(f"Scope: {scope.scope}", "h1")] + _scope_story(b, scope.result, width, compact=len(ok) > 12)
    story += [PageBreak()] + _evidence_story(b, estate.provenance, ok[0].result.metadata if ok else None)
    document.build(story, onFirstPage=decorate, onLaterPages=decorate)
    return Path(path)
