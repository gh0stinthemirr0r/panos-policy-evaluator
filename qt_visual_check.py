"""Capture Qt demo screens offline. Use the bundled synthetic policy by default.

An explicit CSV path enables the extended operator checks. Those screenshots
may contain real policy information and must stay outside the repository.
"""
import os
import sys
import tempfile
import time
from dataclasses import replace

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPainter, QPixmap
from PySide6.QtWidgets import QApplication
from qfluentwidgets import Theme, setTheme, setThemeColor

import evaluator_qt as eq
from connections import Connection
from compare import attach_changes
from estate import EstateResult, ScopeResult, policy_source
from policy_core import CSVReader, analyze, export_bundle
from waivers import Waiver, waiver_for


def settle(ms=600):
    """Let page-switch and segment animations finish before grabbing."""
    deadline = time.monotonic() + ms / 1000
    while time.monotonic() < deadline:
        QApplication.processEvents()
        time.sleep(0.015)


def save(widget, name):
    settle()
    pix = widget.grab()
    composed = QPixmap(pix.size())
    composed.setDevicePixelRatio(pix.devicePixelRatio())
    composed.fill(QColor(eq.BG_DEEP))
    painter = QPainter(composed)
    painter.drawPixmap(0, 0, pix)
    painter.end()
    composed.save(f"SCREENSHOTS/qt_{name}.png")
    print(f"saved SCREENSHOTS/qt_{name}.png")


def scoped(rules, scope, location):
    return [replace(r, scope=scope, location=location, hits_total=None, last_hit=None) for r in rules]


def main():
    csv_path = sys.argv[1] if len(sys.argv) > 1 else "--demo"
    app = QApplication(sys.argv)
    setTheme(Theme.DARK)
    setThemeColor(eq.SIGNAL)
    app.setStyleSheet(eq.APP_QSS)

    window = eq.MainWindow(load_settings=False)
    window.resize(1440, 900)
    try:
        window.setMicaEffectEnabled(False)
    except Exception as exc:
        print("mica disable failed:", exc)
    window.setAttribute(Qt.WA_DontShowOnScreen)
    window.show()
    QApplication.processEvents()

    if csv_path == "--demo":
        os.makedirs("SCREENSHOTS", exist_ok=True)
        window.resize(1440, 900)
        save(window, "v6_analyze")
        window.demo()
        lab = window.traffic_page
        assert lab.trace and lab.trace.rule == "allow-svc-group"
        save(window, "traffic")
        lab.skip_rule()
        assert lab.trace.rule == "allow-443-only"
        save(window, "traffic_compare")
        lab.switch("suite")
        lab.evaluate()
        settle()
        assert len(lab.checks) == 3 and all(c.status == "pass" for c in lab.checks)
        save(window, "traffic_tests")
        window.switchTo(window.review_page)
        window.review_page.table.selectRow(0)
        save(window, "review")
        window.switchTo(window.dashboard_page)
        save(window, "v6_dashboard")
        window.resize(1160, 780)
        lab.switch("trace")
        window.switchTo(lab)
        save(window, "traffic_small")
        window.close()
        return

    manager = window.connections
    pano = manager.add(Connection(name="Panorama Prod", host="panorama.example.com", device_type="panorama", scope="HQ",
                                  rulebase="pre", transport="auto", auth_method="credentials", username="svc-audit",
                                  ssh_username="svc-audit", ssh_host_fingerprint="SHA256:" + "q" * 43, remember_key=True))
    manager.set_key(pano.id, "demo-key")
    manager.record_test(pano.id, True, "4 scopes · 212 ms · API",
                        {"hostname": "panorama-01", "model": "Panorama", "sw-version": "11.1.4", "device_type": "panorama"})
    edge = manager.add(Connection(name="Branch Edge (SSH only)", host="fw-branch.example.com", transport="ssh",
                                  ssh_username="readonly"))
    manager.record_test(edge.id, False, "SSH host key is not trusted yet")
    manager.add(Connection(name="DR Site", host="fw-dr.example.com:8443", enabled=False))
    window.refresh_connections(pano.id)

    client = CSVReader(csv_path)
    rules = client.fetch_rules()
    host = "panorama.example.com"
    notes = ["Selected running rulebase only; inherited, shared, pushed and default rules are not combined into an effective policy."]
    hq = analyze(scoped(rules[:250], "HQ", "pre") + scoped(rules[250:300], "HQ", "post"), {},
                 policy_source(host, "HQ", ["pre", "post"]), notes + client.warnings)
    branches = analyze(scoped(rules[300:380], "Branches", "pre"), {}, policy_source(host, "Branches", ["pre", "post"]), notes)
    shared = analyze(scoped(rules[380:], "shared", "pre"), {}, policy_source(host, "shared", ["pre", "post"]), notes)
    estate = EstateResult(host, {"hostname": "panorama-01", "model": "Panorama", "sw-version": "11.1.4", "device_type": "panorama"},
                          "api", [ScopeResult("shared", ["pre", "post"], shared), ScopeResult("HQ", ["pre", "post"], hq),
                                  ScopeResult("Branches", ["pre", "post"], branches),
                                  ScopeResult("Lab", ["pre", "post"], error="PAN-OS rejected the read request (code 7); verify scope and API permissions")])
    # A baseline with a few rules removed or edited, so the Changes page has drift to show.
    baseline_rules = scoped(rules[:240], "HQ", "pre") + scoped(rules[250:300], "HQ", "post")
    baseline_rules[5] = replace(baseline_rules[5], application=["web-browsing"])
    baseline = analyze(baseline_rules, {}, policy_source(host, "HQ", ["pre", "post"]), notes)
    baseline_dir = tempfile.mkdtemp(prefix="panos-visual-")
    attach_changes(hq, str(export_bundle(baseline, baseline_dir)))
    # Demo accepted risks.
    sec = [i for i in hq.hygiene.items if i.code in ("SEC003", "SEC004")][:2]
    for item in sec:
        window.register.add(waiver_for(item, "hygiene", justification="Legacy application pending re-architecture (demo)",
                                       owner="app-owner", approved_by="CISO delegate", ticket="RISK-1042"))
    window.register.add(Waiver(justification="Temporary migration rules approved for Q4 cut-over (demo)", owner="network-team",
                               approved_by="Change board", ticket="CHG0042001", rule="*", code="LIF001",
                               expires=time.strftime("%Y-%m-%d", time.localtime(time.time() + 20 * 86400))))
    window._apply_waivers(estate)
    window._apply_estate(estate)
    window.select_scope(1)
    QApplication.processEvents()

    os.makedirs("SCREENSHOTS", exist_ok=True)
    pages = [
        ("analyze", window.analyze_page),
        ("connections", window.connections_page),
        ("scopes", window.scopes_page),
        ("dashboard", window.dashboard_page),
        ("findings", window.findings_page),
        ("hygiene", window.hygiene_page),
        ("rules", window.rules_page),
        ("merges", window.merges_page),
        ("changes", window.changes_page),
        ("risk_register", window.risk_page),
        ("overview", window.overview_page),
    ]
    for name, page in pages:
        window.switchTo(page)
        QApplication.processEvents()
        if name == "findings" and window.findings_page.table.rowCount():
            window.findings_page.table.selectRow(0)
        if name == "hygiene" and window.hygiene_page.items_table.rowCount():
            window.hygiene_page.items_table.selectRow(0)
        if name == "changes" and window.changes_page.table.rowCount():
            window.changes_page.table.selectRow(0)
        if name == "risk_register" and window.risk_page.table.rowCount():
            window.risk_page.table.selectRow(0)
        QApplication.processEvents()
        save(window, name)
    for mode in ("lifecycle", "tags", "density"):
        window.switchTo(window.hygiene_page)
        window.set_hygiene_mode(mode)
        table = {"tags": window.hygiene_page.tags_table}.get(mode, window.hygiene_page.items_table)
        if mode != "density" and table.rowCount():
            table.selectRow(0)
        QApplication.processEvents()
        save(window, f"hygiene_{mode}")

    window.switchTo(window.analyze_page)
    window.config_file = os.path.abspath("tests/fixtures/panorama_config.xml")
    window.analyze_page.config_edit.setText(window.config_file)
    window.set_mode("config")
    save(window, "analyze_config")
    window.set_mode("api")

    item = next(i for i in hq.hygiene.items if not i.waiver)
    waiver_dialog = eq.WaiverDialog(window, waiver_for(item, "hygiene"), "Accept risk",
                                    f"{item.severity.upper()} · {item.code} · {item.rule} (position {item.position}, {item.scope})")
    waiver_dialog.setAttribute(Qt.WA_DontShowOnScreen)
    waiver_dialog.show()
    save(waiver_dialog, "waiver_dialog")
    waiver_dialog.close()

    rule = next(r for r in hq.rules if any(f.rule == r.name for f in hq.findings if f.severity == "High"))
    detail = eq.RuleDetailDialog(window, hq, rule)
    detail.setAttribute(Qt.WA_DontShowOnScreen)
    detail.show()
    save(detail, "rule_detail")
    detail.close()

    dialog = eq.ConnectionDialog(window, manager.get(pano.id))
    dialog.setAttribute(Qt.WA_DontShowOnScreen)
    dialog.show()
    QApplication.processEvents()
    save(dialog, "connection_dialog")
    dialog.findChild(eq.ScrollArea).verticalScrollBar().setValue(10_000)
    save(dialog, "connection_dialog_ssh")
    dialog.close()

    ssh_only = eq.ConnectionDialog(window, manager.get(edge.id))
    ssh_only.setAttribute(Qt.WA_DontShowOnScreen)
    ssh_only.show()
    save(ssh_only, "connection_dialog_ssh_only")
    ssh_only.close()

    prompt = eq.SSHPasswordDialog(window, manager.get(edge.id))
    prompt.setAttribute(Qt.WA_DontShowOnScreen)
    prompt.show()
    save(prompt, "ssh_password_dialog")
    prompt.close()

    print("scopes:", window.scopes_page.table.rowCount(), "tabs:", window.findings_page.scope_tabs.bar.count(),
          "findings:", window.findings_page.table.rowCount(), "connections:", window.connections_page.table.rowCount())


if __name__ == "__main__":
    main()
