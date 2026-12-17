"""Standalone, dependency-free HTML audit reports (single scope and estate index). Every value is escaped."""
from __future__ import annotations

import html
import urllib.parse
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Sequence

from app_info import APP_NAME, APP_VERSION

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
RANK = {name: index for index, name in enumerate(SEVERITIES)}


class Markup(str):
    """HTML that is already escaped/constructed by this module (never user text)."""


def esc(value) -> str:
    if isinstance(value, Markup):
        return value
    return html.escape("" if value is None else str(value))


def score_tone(score: Optional[float]) -> str:
    if score is None:
        return "muted"
    return "good" if score >= 80 else "warn" if score >= 60 else "bad"


def compliance_matrix(report) -> List[Dict[str, Any]]:
    """One row per framework control with affected rules, worst severity and waived count."""
    if report is None:
        return []
    groups: Dict[tuple, List[Any]] = defaultdict(list)
    for item in report.items:
        if item.analysis == "compliance":
            groups[(item.framework or item.category, item.control or item.code, item.title)].append(item)
    rows = []
    for (framework, control, title), items in groups.items():
        worst = min((i.severity for i in items), key=lambda s: RANK.get(s, 9))
        rows.append({"framework": framework, "control": control, "title": title, "severity": worst,
                     "rules": len({(i.scope, i.rule) for i in items}), "items": len(items),
                     "waived": sum(1 for i in items if getattr(i, "waiver", ""))})
    return sorted(rows, key=lambda r: (r["framework"], RANK.get(r["severity"], 9), r["control"]))


STYLE = """
:root{--bg:#0b0c0f;--panel:#121316;--panel2:#17181c;--line:#262a31;--text:#e5e7eb;--strong:#fbfbfb;--muted:#8b929c;
--faint:#69707a;--accent:#ff9e40;--good:#7bc98c;--warn:#d9a24a;--bad:#d85c46;--crit:#f0506e;--info:#5fa8c7;color-scheme:dark}
@media (prefers-color-scheme: light){:root{--bg:#f7f7f8;--panel:#fff;--panel2:#f0f1f3;--line:#dcdfe4;--text:#1f2328;
--strong:#0b0c0f;--muted:#57606a;--faint:#6e7781;--accent:#c25e00;--good:#1a7f37;--warn:#9a6700;--bad:#cf222e;--crit:#a40e26;--info:#0969da;color-scheme:light}}
*{box-sizing:border-box}body{font:14px/1.5 system-ui,Segoe UI,sans-serif;margin:0;color:var(--text);background:var(--bg)}
main{padding:24px clamp(16px,4vw,48px) 64px;max-width:1600px;margin:0 auto}
h1{margin:0 0 4px;font-size:26px;color:var(--strong)}h2{margin:40px 0 10px;font-size:18px;color:var(--accent);scroll-margin-top:64px}
h3{margin:18px 0 8px;font-size:14px;color:var(--strong)}p{max-width:1100px}.muted{color:var(--muted)}.mono{font-family:Consolas,monospace}
nav{position:sticky;top:0;z-index:5;background:var(--panel2);border-bottom:1px solid var(--line);padding:8px clamp(16px,4vw,48px);
display:flex;gap:14px;flex-wrap:wrap;font-size:13px}nav a{color:var(--muted);text-decoration:none}nav a:hover{color:var(--accent)}
.cards{display:flex;flex-wrap:wrap;gap:10px;margin:18px 0}.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px 16px;min-width:140px}
.card b{display:block;font:700 22px Consolas,monospace;color:var(--strong)}.card span{font-size:11px;letter-spacing:1px;text-transform:uppercase;color:var(--faint)}
.card small{display:block;color:var(--muted);font-size:11px}.good b,.good{color:var(--good)!important}.warn b,.warn{color:var(--warn)!important}
.bad b,.bad{color:var(--bad)!important}.crit{color:var(--crit)!important}
.bars{display:grid;grid-template-columns:140px 1fr 60px;gap:6px 12px;align-items:center;max-width:760px}
.bar{height:10px;background:var(--panel2);border:1px solid var(--line);border-radius:6px;overflow:hidden}.bar i{display:block;height:100%}
.stack{display:flex;height:14px;border-radius:7px;overflow:hidden;border:1px solid var(--line);max-width:760px;background:var(--panel2)}
.stack i{display:block;height:100%}.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:var(--muted);margin:6px 0 14px}
.legend em{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px;vertical-align:-1px}
.wrap{overflow-x:auto;border:1px solid var(--line);border-radius:8px}table{border-collapse:collapse;width:100%;background:var(--panel)}
th,td{text-align:left;vertical-align:top;padding:7px 10px;border-bottom:1px solid var(--line)}
th{background:var(--panel2);color:var(--muted);position:sticky;top:0;cursor:pointer;white-space:nowrap;user-select:none}
th.sorted-asc::after{content:" ▲"}th.sorted-desc::after{content:" ▼"}tr:hover td{background:var(--panel2)}
.sev{font:700 12px Consolas,monospace}.sev-Critical{color:var(--crit)}.sev-High{color:var(--bad)}.sev-Medium{color:var(--warn)}
.sev-Low{color:var(--info)}.sev-Info{color:var(--muted)}.badge{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px;
border:1px solid var(--line);color:var(--muted);white-space:nowrap}.badge.waived{color:var(--good);border-color:var(--good)}
.toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin:12px 0}
input[type=search]{padding:9px 10px;width:min(520px,100%);background:var(--panel);color:var(--strong);border:1px solid var(--line);border-radius:6px}
.chip{padding:4px 10px;border-radius:14px;border:1px solid var(--line);background:var(--panel);color:var(--text);cursor:pointer;font-size:12px}
.chip[aria-pressed=false]{opacity:.45}label{color:var(--muted);font-size:13px}ul{margin:6px 0}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(360px,1fr));gap:18px}
footer{margin-top:48px;color:var(--faint);font-size:12px;border-top:1px solid var(--line);padding-top:14px}
@media print{nav,.toolbar{display:none}body{background:#fff;color:#000}th{position:static}.wrap{overflow:visible}
:root{--bg:#fff;--panel:#fff;--panel2:#f2f2f2;--line:#ccc;--text:#000;--strong:#000;--muted:#333;--faint:#555}}
"""

SCRIPT = """
(function(){
const q=document.getElementById('search'),hide=document.getElementById('hide-waived'),chips=[...document.querySelectorAll('.chip')];
function apply(){const t=(q&&q.value||'').toLowerCase();const off=new Set(chips.filter(c=>c.getAttribute('aria-pressed')==='false').map(c=>c.dataset.sev));
document.querySelectorAll('table.filterable tbody tr').forEach(r=>{let show=!t||r.textContent.toLowerCase().includes(t);
if(show&&r.dataset.sev&&off.has(r.dataset.sev))show=false;if(show&&hide&&hide.checked&&r.dataset.waived==='1')show=false;r.hidden=!show});
document.querySelectorAll('[data-count-for]').forEach(el=>{const tb=document.getElementById(el.dataset.countFor);if(!tb)return;
const rows=tb.querySelectorAll('tbody tr');el.textContent=[...rows].filter(r=>!r.hidden).length+' / '+rows.length})}
if(q)q.addEventListener('input',apply);if(hide)hide.addEventListener('change',apply);
chips.forEach(c=>c.addEventListener('click',()=>{c.setAttribute('aria-pressed',c.getAttribute('aria-pressed')==='false'?'true':'false');apply()}));
document.querySelectorAll('table.sortable th').forEach((th,i)=>th.addEventListener('click',()=>{const table=th.closest('table'),body=table.tBodies[0];
const asc=!th.classList.contains('sorted-asc');table.querySelectorAll('th').forEach(h=>h.classList.remove('sorted-asc','sorted-desc'));
th.classList.add(asc?'sorted-asc':'sorted-desc');const key=r=>{const c=r.children[th.cellIndex];return c?(c.dataset.sort||c.textContent):''};
const rows=[...body.rows].sort((a,b)=>{const x=key(a),y=key(b),nx=parseFloat(x),ny=parseFloat(y);
const v=(!isNaN(nx)&&!isNaN(ny))?nx-ny:x.localeCompare(y);return asc?v:-v});rows.forEach(r=>body.appendChild(r))}));apply()})();
"""

SEV_COLORS = {"Critical": "var(--crit)", "High": "var(--bad)", "Medium": "var(--warn)", "Low": "var(--info)", "Info": "var(--muted)"}


def card(label, value, tone="", note="") -> str:
    return f'<div class="card {tone}"><b>{esc(value)}</b><span>{esc(label)}</span>{f"<small>{esc(note)}</small>" if note else ""}</div>'


def table(table_id: str, headers: Sequence[str], rows: Iterable[Sequence[Any]], *, row_attrs: Optional[List[Dict[str, str]]] = None,
          filterable: bool = True, empty: str = "None.") -> str:
    rows = list(rows)
    if not rows:
        return f'<p class="muted">{esc(empty)}</p>'
    body = []
    for index, row in enumerate(rows):
        attrs = (row_attrs or [{}] * len(rows))[index] if row_attrs else {}
        attr_text = "".join(f' data-{k}="{esc(v)}"' for k, v in attrs.items())
        cells = []
        for value in row:
            sort = None
            if isinstance(value, tuple) and len(value) == 2:
                value, sort = value
            attr = "" if sort is None else f' data-sort="{html.escape(str(sort))}"'
            cells.append(f"<td{attr}>{esc(value)}</td>")
        body.append(f"<tr{attr_text}>" + "".join(cells) + "</tr>")
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    classes = "sortable" + (" filterable" if filterable else "")
    return (f'<div class="wrap"><table id="{esc(table_id)}" class="{classes}"><thead><tr>{head}</tr></thead>'
            f'<tbody>{"".join(body)}</tbody></table></div>')


def severity_cell(severity: str):
    return Markup(f'<span class="sev sev-{esc(severity)}">{esc(severity)}</span>'), RANK.get(severity, 9)


def waiver_cell(waiver_id: str):
    if waiver_id:
        return Markup(f'<span class="badge waived">accepted · {esc(waiver_id)}</span>'), 1
    return Markup('<span class="badge">open</span>'), 0


def stacked(counts: Dict[str, int]) -> str:
    total = sum(counts.values())
    if not total:
        return '<p class="muted">No items.</p>'
    parts = "".join(f'<i style="width:{counts.get(s, 0) / total * 100:.3f}%;background:{SEV_COLORS[s]}" title="{esc(s)}: {counts.get(s, 0)}"></i>'
                    for s in SEVERITIES if counts.get(s))
    legend = "".join(f'<span><em style="background:{SEV_COLORS[s]}"></em>{esc(s)} {counts.get(s, 0)}</span>'
                     for s in SEVERITIES if counts.get(s))
    return f'<div class="stack">{parts}</div><div class="legend">{legend}</div>'


def score_bars(scores: Dict[str, Optional[float]]) -> str:
    rows = []
    for name, value in scores.items():
        if name == "overall":
            continue
        width = 0 if value is None else max(0.0, min(100.0, value))
        color = {"good": "var(--good)", "warn": "var(--warn)", "bad": "var(--bad)", "muted": "var(--faint)"}[score_tone(value)]
        rows.append(f'<span>{esc(name.title())}</span><div class="bar"><i style="width:{width:.1f}%;background:{color}"></i></div>'
                    f'<span class="mono {score_tone(value)}">{"N/A" if value is None else f"{value:.0f}"}</span>')
    return f'<div class="bars">{"".join(rows)}</div>'


def render_html_report(result) -> str:
    report = getattr(result, "hygiene", None)
    metadata = result.metadata
    waivers = getattr(result, "waivers", None) or {}
    changes = getattr(result, "changes", None)
    provenance = getattr(result, "provenance", None)
    high = sum(f.severity == "High" for f in result.findings)
    waived = sum(1 for f in result.findings if getattr(f, "waiver", "")) + (
        sum(1 for i in report.items if getattr(i, "waiver", "")) if report else 0)
    cards = [card("Rules", len(result.rules)), card("Findings", len(result.findings)),
             card("High severity", high, "bad" if high else ""), card("Merge candidates", len(result.merges)),
             card("Counters known", f"{metadata['known_counters']}/{len(result.rules)}")]
    if report is not None:
        score = report.scores.get("overall")
        adjusted = metadata.get("hygiene_score_adjusted")
        note = f"risk-adjusted {adjusted:.0f}" if adjusted is not None and waived else ""
        cards.insert(0, card("Hygiene score", "N/A" if score is None else f"{score:.0f} · {report.grade}", score_tone(score), note))
    if waivers:
        cards.append(card("Accepted risks", waived, "good" if waived else "", f"{waivers.get('active', 0)} active waivers"))
    if changes:
        s = changes["summary"]
        cards.append(card("Rule changes", s["total_rule_changes"], "warn" if s["total_rule_changes"] else "",
                          f"{s['findings_new']} new · {s['findings_resolved']} resolved findings"))
    sections = [("summary", "Summary"), ("review", "Review queue"), ("findings", "Findings")]
    if report is not None:
        sections += [("hygiene", "Hygiene"), ("compliance", "Compliance")]
    if changes:
        sections.append(("changes", "Changes"))
    if waivers:
        sections.append(("risk", "Accepted risk"))
    if report is not None:
        sections += [("tags", "Tags"), ("density", "Density")]
    sections += [("merges", "Merge candidates"), ("evidence", "Evidence")]
    page = [f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>PAN-OS Policy Evaluation</title><style>{STYLE}</style></head><body>',
            "<nav>" + "".join(f'<a href="#{key}">{esc(label)}</a>' for key, label in sections) + "</nav><main>",
            '<h1 id="summary">PAN-OS Policy Evaluation</h1>',
            f'<p class="muted">{esc(metadata["source"])} · UTC {esc(metadata["generated_at"])} · engine {esc(metadata.get("engine_version", ""))}'
            f'<br><span class="mono">snapshot SHA-256 {esc(metadata["snapshot_sha256"])}</span></p>',
            '<div class="cards">' + "".join(cards) + "</div>", f"<p>{esc(metadata['scope_note'])}</p>"]
    if result.warnings:
        page.append("<h3>Data-quality notices</h3><ul>" + "".join(f"<li>{esc(w)}</li>" for w in result.warnings) + "</ul>")
    finding_counts = {s: sum(f.severity == s for f in result.findings) for s in SEVERITIES}
    page.append('<div class="grid2"><div><h3>Findings by severity</h3>' + stacked(finding_counts) + "</div>")
    if report is not None:
        page.append("<div><h3>Hygiene items by severity</h3>" + stacked(report.severity_breakdown) + "</div></div>")
        page.append("<h3>Health by dimension</h3>" + score_bars(report.scores))
        if report.trend:
            page.append(f"<p class='muted'>Trend vs {esc(report.trend['previous_run'])}: {esc(report.trend['direction'])} "
                        f"({esc(report.trend['overall_delta'])})</p>")
    else:
        page.append("</div>")
    page.append('<div class="toolbar"><input id="search" type="search" placeholder="Filter every table: rule, code, evidence…" '
                'aria-label="Filter every table">' + "".join(
                    f'<button class="chip sev-{s}" data-sev="{s}" aria-pressed="true">{s}</button>' for s in SEVERITIES)
                + ('<label><input type="checkbox" id="hide-waived"> Hide accepted risks</label>' if waivers else "") + "</div>")
    from review_queue import review_rows
    queue = review_rows(result)
    page.append('<h2 id="review">Review queue <span class="muted mono" data-count-for="t-review"></span></h2>'
                '<p>Rules are ranked by their highest open severity, then by new issues at that severity and issue counts. '
                'Accepted risks are excluded from ranking. A dash means no comparable baseline.</p>')
    page.append(table("t-review", ["Rank", "Severity", "Scope", "Rule", "Action", "Open", "New", "Accepted",
                                  "Top issue", "Review steps"],
                      [(r["rank"], severity_cell(r["severity"]), r["scope"], r["rule"], r["action"],
                        r["active"], "—" if r["new"] is None else r["new"], r["accepted"], r["top_issue"],
                        Markup("<br>".join(esc(step) for step in r["next_steps"].splitlines()))) for r in queue],
                      row_attrs=[{"sev": r["severity"]} for r in queue], empty="No rules with open items."))
    page.append(f'<h2 id="findings">Findings &amp; evidence <span class="muted mono" data-count-for="t-findings"></span></h2>')
    page.append(table("t-findings", ["Severity", "Category", "Scope", "Position", "Rule", "Evidence", "Recommendation", "Status"],
                      [(severity_cell(f.severity), f.category, f.scope, (f.position, f.position), f.rule, f.evidence,
                        f.recommendation, waiver_cell(getattr(f, "waiver", ""))) for f in result.findings],
                      row_attrs=[{"sev": f.severity, "waived": "1" if getattr(f, "waiver", "") else "0"} for f in result.findings]))
    if report is not None:
        scores = " · ".join(f"{k.title()}: {'N/A' if v is None else f'{v:.0f}'}" for k, v in report.scores.items())
        page.append(f'<h2 id="hygiene">Policy hygiene <span class="muted mono" data-count-for="t-hygiene"></span></h2><p>{esc(scores)}</p>')
        if report.density.get("top_recommendations"):
            page.append("<ul>" + "".join(f"<li>{esc(x)}</li>" for x in report.density["top_recommendations"]) + "</ul>")
        page.append(table("t-hygiene", ["Severity", "Analysis", "Code", "Title", "Scope", "Position", "Rule", "Message",
                                        "Recommendation", "Status"],
                          [(severity_cell(i.severity), i.analysis, i.code, i.title, i.scope, (i.position, i.position), i.rule,
                            i.message, i.recommendation, waiver_cell(getattr(i, "waiver", ""))) for i in report.items],
                          row_attrs=[{"sev": i.severity, "waived": "1" if getattr(i, "waiver", "") else "0"} for i in report.items]))
        matrix = compliance_matrix(report)
        page.append('<h2 id="compliance">Compliance control mapping</h2><p class="muted">Heuristic mappings of rule '
                    'attributes to framework controls; a prompt for review, not an audit opinion or certification.</p>')
        page.append(table("t-compliance", ["Framework", "Control", "Check", "Worst severity", "Rules", "Items", "Accepted"],
                          [(r["framework"], r["control"], r["title"], severity_cell(r["severity"]), (r["rules"], r["rules"]),
                            (r["items"], r["items"]), (r["waived"], r["waived"])) for r in matrix],
                          row_attrs=[{"sev": r["severity"]} for r in matrix], empty="No compliance items."))
    if changes:
        s = changes["summary"]
        base = changes["baseline"]
        delta = s["score_delta"]
        page.append(f'<h2 id="changes">Changes since baseline</h2><p class="muted">Baseline {esc(base["generated_at"])} · '
                    f'{esc(base["path"])}<br>snapshot {esc(base["snapshot_sha256"])}'
                    + (" · identical snapshot" if changes["identical_snapshot"] else "") + "</p>")
        page.append('<div class="cards">' + "".join([
            card("Rules added", s["rules_added"]), card("Rules removed", s["rules_removed"]),
            card("Modified", s["rules_modified"]), card("Moved", s["rules_moved"]), card("Renamed", s["rules_renamed"]),
            card("New findings", s["findings_new"], "bad" if s["findings_new"] else ""),
            card("Resolved findings", s["findings_resolved"], "good" if s["findings_resolved"] else ""),
            card("Score change", "N/A" if delta is None else f"{delta:+.1f}",
                 "" if delta is None else "good" if delta > 0 else "bad" if delta < 0 else "")]) + "</div>")
        page.append(f'<p>Rules with changed object values: {s.get("rules_with_resolution_changes", 0)}</p>'
                    if s.get("resolution_compared") else '<p>Object values unavailable for comparison.</p>')
        if s.get("object_inventory_changed"):
            page.append("<p>The object inventory fingerprint changed. This can include unused or dynamic objects.</p>")
        if changes.get("escalations"):
            page.append("<h3>Higher severity or previously accepted</h3>" + table(
                "t-escalations", ["Scope", "Rule", "Previous", "Current", "Previous waiver", "Item ID"],
                [(r["scope"], r["rule"], r["prior_severity"], severity_cell(r["severity"]), r["prior_waiver"], r["id"])
                 for r in changes["escalations"]], row_attrs=[{"sev": r["severity"]} for r in changes["escalations"]]))
        page.append(table("t-changes", ["Change", "Scope", "Rule", "Detail"],
                          [(c["change"], c["scope"], c["rule"], c["detail"] + ("" if not c["fields"] else " — " + "; ".join(
                              f"{f['field']}: {f['before']} → {f['after']}" for f in c["fields"]))) for c in changes["rules"]],
                          empty="No rule changes."))
        page.append("<h3>New and resolved findings</h3>" + table(
            "t-finding-changes", ["Change", "Severity", "Category", "Scope", "Rule", "Detail"],
            [(c["change"], severity_cell(c["severity"]), c["code"], c["scope"], c["rule"], c["detail"])
             for c in changes["findings"] + changes["hygiene"]],
            row_attrs=[{"sev": c["severity"]} for c in changes["findings"] + changes["hygiene"]], empty="No finding changes."))
    if waivers:
        page.append(f'<h2 id="risk">Accepted risk register</h2><p class="muted">Evaluated on {esc(waivers.get("evaluated_on"))} · '
                    f'{esc(waivers.get("active", 0))} active, {esc(waivers.get("expired", 0))} expired, '
                    f'{esc(waivers.get("revoked", 0))} revoked. Waived items remain listed above and are excluded only from CI thresholds.</p>')
        page.append(table("t-waivers", ["Waiver", "Target", "Owner", "Approved by", "Ticket", "Expires", "Matched", "Justification"],
                          [(w["id"], " · ".join(x for x in (w.get("rule"), w.get("code"), w.get("scope"), w.get("item_id")) if x),
                            w.get("owner"), w.get("approved_by"), w.get("ticket"), w.get("expires"), (w.get("matched"), w.get("matched")),
                            w.get("justification")) for w in waivers.get("waivers") or []], empty="No waiver matched this result."))
        if waivers.get("notes"):
            page.append("<ul>" + "".join(f"<li>{esc(n)}</li>" for n in waivers["notes"]) + "</ul>")
    if report is not None:
        page.append('<h2 id="tags">Tag catalog</h2>' + table(
            "t-tags", ["Tag", "Class", "Uses", "Enabled", "Disabled", "Suggested", "Reason"],
            [(t.tag, t.classification, (t.frequency, t.frequency), t.enabled_rules, t.disabled_rules, t.suggested_action, t.reason)
             for t in report.tags]))
        page.append('<h2 id="density">Policy density</h2>' + table(
            "t-density", ["Metric", "Value"],
            [(k.replace("_", " "), v) for k, v in report.density.items() if k != "top_recommendations"], filterable=False))
    page.append('<h2 id="merges">Merge candidates</h2>' + table(
        "t-merges", ["Scope", "Source rules", "Positions", "Confidence", "Ordering assessment", "Notes"],
        [(m.scope, ", ".join(m.source_rules), ", ".join(map(str, m.positions)), m.confidence,
          m.order_reason or "No potentially overlapping intervening rules", m.notes) for m in result.merges]))
    resolution = metadata.get("object_resolution") or {}
    page.append('<h2 id="evidence">Evidence &amp; provenance</h2>')
    rows = [("Object resolution", resolution.get("mode", "literal")), ("Resolution detail", resolution.get("detail", ""))]
    if resolution.get("mode") == "objects":
        rows += [("Object namespaces", ", ".join(resolution.get("namespaces", []))),
                 ("Objects available", ", ".join(f"{k} {v}" for k, v in (resolution.get("objects") or {}).items())),
                 ("Values resolved", f"{resolution.get('resolved', 0)} of {resolution.get('references', 0)}"),
                 ("Unresolved examples", ", ".join(resolution.get("unresolved_examples", [])) or "none"),
                 ("Objects SHA-256", metadata.get("objects_sha256", ""))]
    if provenance:
        rows += [("Operator", f"{provenance.get('operator')} on {provenance.get('workstation')} ({provenance.get('platform')})"),
                 ("Tool", f"{provenance.get('tool')} {provenance.get('tool_version')} · engine {provenance.get('engine_version')}"),
                 ("Transport", f"{provenance.get('transport')} · {provenance.get('endpoint')}"),
                 ("Read operations", f"{provenance.get('operations')} ({provenance.get('operations_failed')} failed) · read-only")]
        evidence = provenance.get("evidence") or {}
        if evidence:
            rows += [("Evidence file", f"{evidence.get('file')} · {evidence.get('bytes')} bytes · SHA-256 {evidence.get('sha256')}")]
    page.append(table("t-evidence", ["Item", "Value"], rows, filterable=False))
    if provenance and provenance.get("collection"):
        log = provenance["collection"][:500]
        page.append("<h3>Collection log</h3>" + table(
            "t-collection", ["Time (UTC)", "Transport", "Operation", "Target", "ms", "Bytes", "Status"],
            [(r["at"], r["transport"], r["operation"], r["target"], r["duration_ms"], r["bytes"], r["status"]) for r in log],
            filterable=False))
    page.append(f"<footer>{esc(APP_NAME)} {esc(APP_VERSION)} · read-only evaluation; findings are review prompts for a human "
                "change owner, never automatic changes. Conclusions are limited to the supplied scope and rulebase.</footer>")
    page.append(f"</main><script>{SCRIPT}</script></body></html>")
    return "".join(page)


def render_estate_index(summary: Dict[str, Any]) -> str:
    device = summary.get("device") or {}
    rows, attrs = [], []
    for row in summary["scopes"]:
        name = row["scope"]
        if row.get("folder"):
            href = html.escape(urllib.parse.quote(row["folder"]) + "/report.html", quote=True)
            name = Markup(f'<a href="{href}" style="color:var(--accent)">{esc(row["scope"])}</a>')
        score = row.get("hygiene_score")
        grade_text = "" if score is None else f"{score:.0f} {row.get('hygiene_grade', '')}"
        status = "ok" if row["status"] == "ok" else f"failed: {row['error']}"
        changes = row.get("changes") or {}
        rows.append([(name, row["scope"]), row["rulebases"], (row.get("rule_count", ""), row.get("rule_count", -1)),
                     (row.get("finding_count", ""), row.get("finding_count", -1)), (row.get("high", ""), row.get("high", -1)),
                     (Markup(f'<span class="{score_tone(score)}">{esc(grade_text)}</span>'), -1 if score is None else score),
                     (row.get("merge_candidates", ""), row.get("merge_candidates", -1)),
                     (row.get("waived", ""), row.get("waived", -1)),
                     (changes.get("total_rule_changes", ""), changes.get("total_rule_changes", -1)),
                     (Markup(f'<span class="{"good" if row["status"] == "ok" else "bad"}">{esc(status)}</span>'), status)])
        attrs.append({})
    ok = [r for r in summary["scopes"] if r["status"] == "ok"]
    scores = [r["hygiene_score"] for r in ok if r.get("hygiene_score") is not None]
    cards = [card("Scopes", summary["scope_count"]), card("Evaluated", summary["successful"]),
             card("Failed", summary["failed"], "bad" if summary["failed"] else ""),
             card("Rules", sum(r.get("rule_count", 0) for r in ok)), card("Findings", sum(r.get("finding_count", 0) for r in ok)),
             card("High severity", sum(r.get("high", 0) for r in ok), "bad" if any(r.get("high") for r in ok) else ""),
             card("Lowest hygiene", "N/A" if not scores else f"{min(scores):.0f}", score_tone(min(scores) if scores else None))]
    warnings = "".join(f"<li>{esc(w)}</li>" for w in summary.get("warnings") or [])
    provenance = summary.get("provenance") or {}
    evidence = provenance.get("evidence") or {}
    origin = (f"<br>Evidence file {esc(evidence.get('file'))} · SHA-256 <span class='mono'>{esc(evidence.get('sha256'))}</span>"
              if evidence else "")
    who = (f" · run by {esc(provenance.get('operator'))} on {esc(provenance.get('workstation'))} · "
           f"{esc(provenance.get('operations'))} read operations" if provenance else "")
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>PAN-OS Estate Evaluation</title><style>{STYLE}</style></head><body><main>'
            f'<h1>PAN-OS Estate Evaluation</h1><p class="muted">{esc(summary["host"])} · {esc(device.get("model", ""))} · PAN-OS '
            f'{esc(device.get("sw-version", "?"))} · {esc(device.get("device_type", ""))} · transport {esc(summary["transport"])} · '
            f'UTC {esc(summary["generated_at"])}{who}{origin}</p>'
            f'<div class="cards">{"".join(cards)}</div>'
            f'<p>{esc(summary["successful"])} of {esc(summary["scope_count"])} scopes evaluated. Each scope is a separate rulebase; '
            f'conclusions do not cross scopes and inheritance of rules is not resolved.</p>{f"<ul>{warnings}</ul>" if warnings else ""}'
            '<div class="toolbar"><input id="search" type="search" placeholder="Filter scopes…" aria-label="Filter scopes">'
            '<a href="review_queue.csv" download>Download review queue for all scopes (CSV)</a></div>'
            + table("t-scopes", ["Scope", "Rulebases", "Rules", "Findings", "High", "Hygiene", "Merge candidates", "Accepted risks",
                                 "Rule changes", "Status"], rows, row_attrs=attrs)
            + f"<footer>{esc(APP_NAME)} {esc(APP_VERSION)} · read-only evaluation.</footer></main><script>{SCRIPT}</script></body></html>")
