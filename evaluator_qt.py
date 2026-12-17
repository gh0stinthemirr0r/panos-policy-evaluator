#!/usr/bin/env python3
"""PAN-OS Policy Evaluator 6 — PySide6 desktop application.

Read-only, scope-aware and object-aware analysis with evidence, policy hygiene scoring, an accepted-risk
register, drift against earlier audits, saved API/SSH connections, offline configuration files,
asynchronous operation and audit exports (HTML, JSON, CSV, XLSX, PDF, SARIF). Qt/Fluent port of the
Tkinter evaluator (evaluator.py, original author: Aaron Stovall). The analysis engine (policy_core.py),
hygiene engine (hygiene.py), readers (panos_reader.py, ssh_reader.py, config_reader.py), connection
manager (connections.py) and exporters (reporting.py, report_html.py, pdf_report.py, ci_formats.py)
are shared with the command-line interface.
"""
from __future__ import annotations

import datetime as dt
import html
import json
import os
import re
import sys
import tempfile
import threading
from dataclasses import asdict, replace
from typing import Any, Callable, Dict, List, Optional

import pandas as pd
from tabulate import tabulate

from PySide6.QtCore import QDate, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QAction, QColor, QCursor, QFont, QGuiApplication, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication, QDialog, QDialogButtonBox, QFileDialog, QFrame, QGridLayout,
    QHBoxLayout, QLabel, QPlainTextEdit, QSplitter, QStackedWidget,
    QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)
from qfluentwidgets import (
    BodyLabel, CalendarPicker, CaptionLabel, CheckBox, ComboBox as FComboBox, DisplayLabel, EditableComboBox,
    FluentIcon as FIF, FluentWindow, HeaderCardWidget, IndeterminateProgressBar,
    InfoBar, InfoBarPosition, LineEdit, MessageBox,
    PasswordLineEdit, PrimaryPushButton, PushButton, RoundMenu,
    SearchLineEdit, SegmentedWidget, SimpleCardWidget, StrongBodyLabel,
    ScrollArea, TabBar, TableWidget, TextBrowser, Theme, setTheme, setThemeColor,
)

import app_logging
import hygiene
from app_info import APP_NAME, APP_VERSION
from bundle_loader import load_report
from compare import attach_changes, change_rows, compare as compare_bundle, find_baseline, load_baseline, resolve_baseline
from config_reader import ConfigXMLReader
from connections import CONNECTIONS_FILE, TRANSPORT_LABELS, TRANSPORTS, Connection, ConnectionManager
from estate import (EstateResult, ScopeResult, analyze_estate, apply_estate_waivers, attach_estate_changes,
                    attach_estate_trends, export_estate, host_label)
from panos_reader import PanOSReader, generate_api_key, normalize_endpoint
from provenance import build_provenance, utc_now
from integrity import verify_report
from qt_review import ReviewPage
from qt_traffic import TrafficPage, EXAMPLES, SAMPLE_CONFIG
from policy_trace import load_suite
from qt_charts import BarList, ScoreRing, SeverityBar
from qt_theme import (BG_DEEP, HAIRLINE, PANEL, PANEL_SUNKEN, SEVERITY_COLORS, SEVERITY_ORDER, SEVERITY_RANK, SIGNAL,
                      STATUS_CRIT, STATUS_FAIL, STATUS_INFO, STATUS_OK, STATUS_WARN, TEXT_FAINT, TEXT_MUTED,
                      TEXT_PRIMARY, mono_font, score_color)
from report_html import compliance_matrix
from ssh_reader import SSHPolicyReader, fetch_host_key
from policy_core import (
    AnalysisCancelled, CSVReader, Proposal, RuleLike, ShadowFinding, analyze,
)
from waivers import WAIVERS_FILE, Waiver, WaiverRegister, waiver_for

CONF_FILE = "evaluator.conf"
HYGIENE_CONF_FILE = "hygiene.conf.json"
LOG_FILE = os.path.join("logs", "panos-evaluator.log")
TRANSPORT_NAMES = {"api": "XML API", "ssh": "SSH CLI", "csv": "CSV import", "config": "Configuration file"}
log = app_logging.get_logger("gui")
CREDENTIAL_LABELS = {
    "session": "In memory (session)",
    "saved": "Saved · Windows DPAPI",
    "environment": "PANOS_API_KEY variable",
    "missing": "Missing",
}
SSH_CREDENTIAL_LABELS = {
    "session": "password in memory",
    "saved": "password saved (DPAPI)",
    "environment": "PANOS_SSH_PASSWORD variable",
    "missing": "no password",
    "key_file": "private key file",
}

HEADER_ORDER = [
    "Position", "Name", "Tags", "Type", "Source Zone", "Source Address", "Source User", "Source Device",
    "Destination Zone", "Destination Address", "Destination Device", "Application", "Service", "Action",
    "Profile", "Options", "Rule Usage Hit Count", "Rule Usage Last Hit", "Rule Usage First Hit",
    "Rule Usage Apps Seen", "Days With No New Apps", "Modified", "Created", "Recommendation",
]

RULE_COLUMNS = [
    ("Position", 70), ("Name", 200), ("Tags", 140), ("Type", 90),
    ("Source Zone", 110), ("Source Address", 150), ("Source User", 110), ("Source Device", 110),
    ("Destination Zone", 110), ("Destination Address", 150), ("Destination Device", 110),
    ("Application", 120), ("Service", 120), ("Action", 90), ("Profile", 140), ("Options", 140),
    ("Hits", 90), ("Last Hit", 110), ("First Hit", 110), ("Apps Seen", 90),
    ("Days No Apps", 110), ("Modified", 110), ("Created", 110), ("Recommendation", 280),
]


def icon(name: str, fallback=FIF.SETTING):
    return getattr(FIF, name, fallback)


def confirm_host_key(parent, host: str, port: int, fingerprint: str, key_type: str, previous: str = "") -> bool:
    text = ""
    if previous and previous != fingerprint:
        text += f"WARNING: this host key differs from the key trusted earlier.\nPrevious: {previous}\n\n"
    text += (f"Host: {host}:{port}\nKey type: {key_type}\nFingerprint: {fingerprint}\n\n"
             "Trust this key only if it matches the fingerprint confirmed by the device administrator "
             "(for example from the device console). A wrong key could send the SSH password to an impostor.")
    box = MessageBox("Trust SSH host key?", text, parent)
    box.yesButton.setText("Trust key")
    box.cancelButton.setText("Cancel")
    return bool(box.exec())


APP_QSS = f"""
QTableWidget {{
    background-color: {PANEL};
    alternate-background-color: #16171B;
    gridline-color: {HAIRLINE};
    border: 1px solid {HAIRLINE};
    border-radius: 8px;
    selection-background-color: rgba(255, 158, 64, 0.16);
    selection-color: {TEXT_PRIMARY};
}}
QTableWidget::item {{
    padding: 4px 8px;
    border: none;
}}
QTableWidget::item:selected {{
    background-color: rgba(255, 158, 64, 0.16);
    color: {TEXT_PRIMARY};
}}
QHeaderView::section {{
    background-color: #17181C;
    color: {TEXT_MUTED};
    border: none;
    border-bottom: 1px solid {HAIRLINE};
    padding: 6px 8px;
    font-family: 'Segoe UI';
    font-weight: 600;
}}
QTableCornerButton::section {{
    background-color: #17181C;
    border: none;
}}
QScrollBar:vertical {{
    background: transparent;
    width: 10px;
    margin: 2px;
}}
QScrollBar::handle:vertical {{
    background: #2E3138;
    border-radius: 5px;
    min-height: 30px;
}}
QScrollBar::handle:vertical:hover {{
    background: #3A3E47;
}}
QScrollBar:horizontal {{
    background: transparent;
    height: 10px;
    margin: 2px;
}}
QScrollBar::handle:horizontal {{
    background: #2E3138;
    border-radius: 5px;
    min-width: 30px;
}}
QScrollBar::handle:horizontal:hover {{
    background: #3A3E47;
}}
QScrollBar::add-line, QScrollBar::sub-line,
QScrollBar::add-page, QScrollBar::sub-page {{
    background: transparent;
    border: none;
    width: 0px;
    height: 0px;
}}
QSplitter::handle {{
    background: transparent;
}}
QSplitter::handle:vertical {{
    height: 6px;
}}
#StatValue {{
    color: {TEXT_PRIMARY};
    background: transparent;
    border: none;
}}
#StatName {{
    color: {TEXT_FAINT};
    background: transparent;
    border: none;
}}
#StatusLabel {{
    color: {TEXT_MUTED};
    background: transparent;
    border: none;
}}
#PageHint {{
    color: {TEXT_FAINT};
    background: transparent;
    border: none;
}}
#DetailPane {{
    background-color: {PANEL_SUNKEN};
    border: 1px solid {HAIRLINE};
    border-radius: 8px;
    color: {TEXT_MUTED};
}}
#Divider {{
    background-color: {HAIRLINE};
    max-width: 1px;
}}
QDialog {{
    background-color: {BG_DEEP};
}}
QPlainTextEdit {{
    background-color: {PANEL_SUNKEN};
    color: {TEXT_MUTED};
    border: 1px solid {HAIRLINE};
    border-radius: 8px;
}}
"""

# -----------------------------
# Shared helpers (kept in sync with evaluator.py)
# -----------------------------

def now_iso() -> str:
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def read_conf(path: str) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_conf(path: str, data: Dict[str, Any]) -> None:
    data = {k: v for k, v in data.items() if k != "api_key"}
    folder = os.path.dirname(os.path.abspath(path))
    fd, temporary = tempfile.mkstemp(prefix=".evaluator-", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(data, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.remove(temporary)


def check_dependencies() -> List[str]:
    """Check if all dependencies required by the Qt build are available."""
    from credential_store import default_store
    store = default_store()
    issues = ["HTTPS XML API: available (Python standard library)",
              f"Saved API keys: {store.description}"]
    try:
        import paramiko
        issues.append(f"SSH CLI fallback: available (paramiko {paramiko.__version__})")
    except ImportError:
        issues.append("SSH CLI fallback: NOT AVAILABLE - Run: pip install paramiko")
    for module in ("pandas", "tabulate", "openpyxl"):
        try:
            __import__(module)
            issues.append(f"{module}: available")
        except ImportError:
            issues.append(f"{module}: NOT AVAILABLE - Run: pip install {module}")
    return issues


def console(text: str) -> None:
    """Print to the console when there is one, never failing on encoding (cp1252) or a missing stream."""
    stream = sys.stdout
    if stream is None:
        return
    try:
        stream.write(text + "\n")
    except (UnicodeEncodeError, OSError, ValueError):
        try:
            stream.write(text.encode("ascii", "replace").decode("ascii") + "\n")
        except Exception:
            pass


def truncate(value: Any, max_len: int = 50) -> str:
    if value is None:
        return ""
    text = str(value)
    return text[:max_len] + "..." if len(text) > max_len else text


def format_score(score: Optional[float]) -> str:
    return "N/A" if score is None else f"{score:.0f}"


# -----------------------------
# Background workers
# -----------------------------
class AnalysisWorker(QThread):
    progressed = Signal(str)
    result_ready = Signal(object)
    failed = Signal(str)
    cancelled = Signal(str)

    def __init__(self, client, source: str, cancel: threading.Event, redact: Optional[str] = None,
                 hygiene_config: Optional[Dict[str, Any]] = None, output_dir: str = "", parent=None,
                 compare_previous: bool = True):
        super().__init__(parent)
        self.client = client
        self.source = source
        self.cancel = cancel
        self.redact = redact
        self.hygiene_config = hygiene_config
        self.output_dir = output_dir
        self.compare_previous = compare_previous

    def run(self):
        try:
            started = utc_now()
            rules = self.client.fetch_rules()
            self.progressed.emit("Reading rule usage counters…")
            hits = self.client.fetch_hit_counts()
            self.progressed.emit("Evaluating policy, hygiene and evidence…")
            result = analyze(rules, hits, self.source, self.client.warnings, self.cancel,
                             hygiene_config=self.hygiene_config)
            result.provenance = build_provenance(self.client, started)
            try:
                hygiene.attach_trend(result, self.output_dir)
            except OSError:
                pass
            if self.compare_previous:
                self.progressed.emit("Comparing with the previous run…")
                try:
                    attach_changes(result, output_dir=self.output_dir)
                except (OSError, ValueError) as exc:
                    result.warnings.append(f"Baseline comparison skipped: {exc}")
            self.result_ready.emit(result)
        except AnalysisCancelled:
            self.cancelled.emit("Analysis cancelled. Previous results retained.")
        except Exception as exc:
            message = str(exc)
            if self.redact:
                message = message.replace(self.redact, "[redacted]")
            self.failed.emit(message)


class EstateWorker(QThread):
    """Read every device group / VSYS (or one scope) and evaluate each as its own result."""
    progressed = Signal(str)
    result_ready = Signal(object)
    failed = Signal(str)
    cancelled = Signal(str)

    def __init__(self, reader, host: str, scopes: Optional[List[str]], include_shared: bool, cancel: threading.Event,
                 secrets: List[str], hygiene_config: Optional[Dict[str, Any]], output_dir: str, parent=None,
                 objects: bool = True, compare_previous: bool = True):
        super().__init__(parent)
        self.reader, self.host, self.scopes, self.include_shared = reader, host, scopes, include_shared
        self.cancel, self.secrets, self.hygiene_config, self.output_dir = cancel, secrets, hygiene_config, output_dir
        self.objects, self.compare_previous = objects, compare_previous

    def run(self):
        try:
            if callable(self.reader) and not hasattr(self.reader, "fetch_system_info"):
                self.progressed.emit("Parsing the configuration file…")
                self.reader = self.reader()
            if not self.host:
                self.host = self.reader.fetch_system_info().get("hostname") or "configuration"
            transport = TRANSPORT_NAMES.get(getattr(self.reader, "transport", "api"), "API")
            self.progressed.emit(f"Reading device information from {host_label(self.host)}…")
            estate = analyze_estate(
                self.reader, self.host, self.scopes, self.include_shared, self.hygiene_config, self.cancel,
                progress=lambda i, n, scope: self.progressed.emit(
                    f"Scope {i}/{n}: {scope} — reading rulebases{' and objects' if self.objects else ''} "
                    f"({transport}) and evaluating…"),
                objects=self.objects)
            try:
                attach_estate_trends(estate, self.output_dir)
            except OSError:
                pass
            if self.compare_previous:
                self.progressed.emit("Comparing every scope with its previous run…")
                attach_estate_changes(estate, self.output_dir)
            self.result_ready.emit(estate)
        except AnalysisCancelled:
            self.cancelled.emit("Analysis cancelled. Previous results retained.")
        except Exception as exc:
            message = str(exc) or exc.__class__.__name__
            for secret in self.secrets:
                message = message.replace(secret, "[redacted]")
            self.failed.emit(message)
        finally:
            try:
                self.reader.close()
            except Exception:
                pass


class TaskWorker(QThread):
    """Run a callable off the UI thread. Secrets appended to `secrets` are redacted from errors."""
    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, fn: Callable[[], Any], secrets: List[str], parent=None):
        super().__init__(parent)
        self.fn = fn
        self.secrets = secrets

    def run(self):
        try:
            self.succeeded.emit(self.fn())
        except AnalysisCancelled:
            self.failed.emit("Cancelled.")
        except Exception as exc:
            message = str(exc) or exc.__class__.__name__
            for secret in self.secrets:
                if secret:
                    message = message.replace(secret, "[redacted]")
            self.failed.emit(message)


def start_task(owner: QWidget, fn, on_ok, on_fail, secrets: Optional[List[str]] = None) -> TaskWorker:
    worker = TaskWorker(fn, secrets if secrets is not None else [], owner)
    worker.succeeded.connect(on_ok)
    worker.failed.connect(on_fail)
    tasks = owner.__dict__.setdefault("_tasks", set())
    tasks.add(worker)
    worker.finished.connect(lambda: tasks.discard(worker))
    worker.start()
    return worker


class ExportWorker(QThread):
    finished_ok = Signal(str)
    failed = Signal(str)

    def __init__(self, job: Callable[[], Any], parent=None):
        super().__init__(parent)
        self.job = job

    def run(self):
        try:
            path = self.job()
            self.finished_ok.emit(str(path))
        except Exception as exc:
            self.failed.emit(f"Export failed: {exc}")


# -----------------------------
# Custom widgets
# -----------------------------
class SortItem(QTableWidgetItem):
    """Table item with an explicit sort key (severity rank, numeric position)."""

    def __init__(self, text: str, sort_key=None):
        super().__init__(text)
        self.sort_key = sort_key

    def __lt__(self, other: QTableWidgetItem) -> bool:
        mine = self.sort_key if self.sort_key is not None else self.text()
        theirs = getattr(other, "sort_key", None)
        theirs = theirs if theirs is not None else other.text()
        try:
            return mine < theirs
        except TypeError:
            return str(mine) < str(theirs)


class StatBlock(QWidget):
    """Single KPI: large monospace value over a faint uppercase label."""

    def __init__(self, name: str, parent=None, size: int = 20):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 14, 18, 14)
        layout.setSpacing(2)
        self.value_label = QLabel("—")
        self.value_label.setObjectName("StatValue")
        self.value_label.setFont(mono_font(size, bold=True))
        name_label = QLabel(name.upper())
        name_label.setObjectName("StatName")
        name_font = QFont("Segoe UI", 8)
        name_font.setLetterSpacing(QFont.AbsoluteSpacing, 1.6)
        name_label.setFont(name_font)
        layout.addWidget(self.value_label)
        layout.addWidget(name_label)

    def set_value(self, text: str, color: Optional[str] = None):
        self.value_label.setText(text)
        self.value_label.setStyleSheet(f"color: {color};" if color else f"color: {TEXT_PRIMARY};")


def form_label(text: str) -> QLabel:
    label = QLabel(text)
    label.setObjectName("StatName")
    font = QFont("Segoe UI", 8)
    font.setLetterSpacing(QFont.AbsoluteSpacing, 1.2)
    label.setFont(font)
    label.setStyleSheet(f"color: {TEXT_FAINT};")
    return label


def kpi_strip(names, size=20):
    card = SimpleCardWidget()
    row = QHBoxLayout(card)
    row.setContentsMargins(4, 0, 4, 0)
    row.setSpacing(0)
    blocks: Dict[str, StatBlock] = {}
    for index, key in enumerate(names):
        if index:
            divider = QFrame()
            divider.setObjectName("Divider")
            divider.setFrameShape(QFrame.VLine)
            row.addWidget(divider)
        block = StatBlock(key, size=size)
        blocks[key] = block
        row.addWidget(block, 1)
    return card, blocks


class ScopeTabs(QWidget):
    """Scope tab strip (one tab per device group / VSYS) kept in sync across all result pages."""

    def __init__(self, mw: "MainWindow"):
        super().__init__(mw)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        layout.addWidget(form_label("SCOPE"))
        self.bar = TabBar(self)
        self.bar.setAddButtonVisible(False)
        self.bar.setTabsClosable(False)
        self.bar.setMovable(False)
        self.bar.setScrollable(True)
        self.bar.setTabMaximumWidth(280)
        self.bar.currentChanged.connect(mw.select_scope)
        layout.addWidget(self.bar, 1)
        self.caption = CaptionLabel("")
        self.caption.setObjectName("PageHint")
        layout.addWidget(self.caption)
        self.hide()

    def populate(self, scopes: List[ScopeResult], index: int):
        bar = self.bar
        bar.blockSignals(True)
        bar.clear()
        for i, scope in enumerate(scopes):
            if scope.ok:
                summary = scope.summary()
                grade = summary.get("hygiene_grade")
                bar.addTab(f"scope-{i}", f"{scope.scope}  ·  {grade}" if grade else scope.scope)
                bar.setTabToolTip(i, f"{summary['rulebases'] or 'import'} · {summary['rule_count']} rules · "
                                     f"{summary['finding_count']} findings · hygiene {format_score(summary['hygiene_score'])}")
            else:
                bar.addTab(f"scope-{i}", f"✗ {scope.scope}")
                bar.setTabToolTip(i, scope.error)
                bar.setTabTextColor(i, QColor(STATUS_FAIL))
        if scopes:
            bar.setCurrentIndex(index)
        bar.blockSignals(False)
        failed = sum(not s.ok for s in scopes)
        self.caption.setText(f"{len(scopes)} scopes" + (f" · {failed} failed" if failed else ""))
        self.setVisible(len(scopes) > 1)

    def select(self, index: int):
        self.bar.blockSignals(True)
        self.bar.setCurrentIndex(index)
        self.bar.blockSignals(False)


class DetailDialog(QDialog):
    """Modal dark dialog showing monospace detail text (rule, merge, summary, config)."""

    def __init__(self, title: str, heading: str, text: str, parent=None, size=(940, 640)):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(*size)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)
        heading_label = StrongBodyLabel(heading)
        heading_label.setStyleSheet("font-size: 16px;")
        layout.addWidget(heading_label)
        viewer = QPlainTextEdit()
        viewer.setReadOnly(True)
        viewer.setFont(mono_font(9))
        viewer.setPlainText(text)
        style_scrollbars(viewer)
        layout.addWidget(viewer, 1)
        buttons = QDialogButtonBox(QDialogButtonBox.Close)
        buttons.rejected.connect(self.reject)
        buttons.accepted.connect(self.accept)
        close_button = buttons.button(QDialogButtonBox.Close)
        close_button.setStyleSheet(
            f"QPushButton {{ background: {PANEL}; color: {TEXT_PRIMARY}; border: 1px solid {HAIRLINE};"
            f" border-radius: 6px; padding: 6px 22px; }}"
            f"QPushButton:hover {{ background: #1B1D22; }}")
        layout.addWidget(buttons, 0, Qt.AlignRight)


SCROLL_QSS = f"""
QScrollBar:vertical {{
    background: transparent;
    width: 10px;
    margin: 2px;
}}
QScrollBar::handle:vertical {{
    background: #2E3138;
    border-radius: 5px;
    min-height: 30px;
}}
QScrollBar::handle:vertical:hover {{
    background: #3A3E47;
}}
QScrollBar:horizontal {{
    background: transparent;
    height: 10px;
    margin: 2px;
}}
QScrollBar::handle:horizontal {{
    background: #2E3138;
    border-radius: 5px;
    min-width: 30px;
}}
QScrollBar::handle:horizontal:hover {{
    background: #3A3E47;
}}
QScrollBar::add-line, QScrollBar::sub-line,
QScrollBar::add-page, QScrollBar::sub-page {{
    background: transparent;
    border: none;
    width: 0px;
    height: 0px;
}}
"""


def overlay_style(widget: QWidget, extra_qss: str) -> None:
    """Append QSS after the widget's own stylesheet so it wins the cascade."""
    widget.setStyleSheet(widget.styleSheet() + extra_qss)


def style_scrollbars(area) -> None:
    """Apply the dark scrollbar style directly on a scroll area's scrollbars."""
    for bar in (area.verticalScrollBar(), area.horizontalScrollBar()):
        bar.setStyleSheet(SCROLL_QSS)
    # qfluentwidgets SmoothScrollDelegate replaces the native bars with custom
    # painted SmoothScrollBar overlays; recolor those to the same dark ramp.
    delegate = getattr(area, "scrollDelagate", None)
    if delegate is not None:
        for smooth_bar in (delegate.vScrollBar, delegate.hScrollBar):
            smooth_bar.setGrooveColor("transparent", "transparent")
            smooth_bar.setHandleColor("#3A3E47", "#3A3E47")


def style_table(table: TableWidget, widths: Optional[List[int]] = None) -> None:
    table.setFont(mono_font(9))
    table.setAlternatingRowColors(True)
    table.setEditTriggers(QTableWidget.NoEditTriggers)
    table.setSelectionBehavior(QTableWidget.SelectRows)
    table.setSelectionMode(QTableWidget.SingleSelection)
    table.verticalHeader().setVisible(False)
    table.verticalHeader().setDefaultSectionSize(30)
    table.setShowGrid(False)
    if widths:
        for index, width in enumerate(widths):
            table.setColumnWidth(index, width)
    style_scrollbars(table)


def severity_item(severity: str) -> SortItem:
    item = SortItem(severity, SEVERITY_RANK.get(severity, 9))
    item.setForeground(QColor(SEVERITY_COLORS.get(severity, TEXT_MUTED)))
    item.setFont(mono_font(9, bold=True))
    return item


def detail_block(label: str, value: str) -> str:
    return (f"<span style='color:{TEXT_FAINT}; letter-spacing:1px;'>{html.escape(label)}</span><br>"
            f"<span style='color:{TEXT_MUTED};'>{html.escape(value)}</span><br><br>")


def dialog_button_row(*widgets) -> QHBoxLayout:
    row = QHBoxLayout()
    row.setSpacing(10)
    for widget in widgets:
        if widget is None:
            row.addStretch(1)
        else:
            row.addWidget(widget)
    return row


# -----------------------------
# Dialogs
# -----------------------------
class ConnectionDialog(QDialog):
    """Create or edit a connection profile; generate keys, discover scopes and test before saving."""

    def __init__(self, mw: "MainWindow", connection: Optional[Connection] = None):
        super().__init__(mw)
        self.mw, self.manager, self.original = mw, mw.connections, connection
        self._busy = False
        self._secrets: List[str] = []
        self.generated_key = ""
        self.last_test: Optional[Dict[str, Any]] = None
        self.saved_id = ""
        base = connection or Connection(name="", host="")
        self.setWindowTitle("Edit connection" if connection else "New connection")
        self.resize(860, 840)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 18)
        outer.setSpacing(10)
        scroll = ScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")
        body = QWidget()
        body.setObjectName("DialogBody")
        body.setStyleSheet("#DialogBody { background: transparent; }")
        scroll.setWidget(body)
        scroll.viewport().setStyleSheet("background: transparent;")
        style_scrollbars(scroll)
        outer.addWidget(scroll, 1)
        self._outer = outer
        layout = QVBoxLayout(body)
        layout.setContentsMargins(24, 22, 24, 8)
        layout.setSpacing(14)
        heading = StrongBodyLabel("Edit connection" if connection else "New connection")
        heading.setStyleSheet("font-size: 17px;")
        layout.addWidget(heading)
        hint = CaptionLabel("")
        self.hint = hint
        hint.setObjectName("PageHint")
        hint.setWordWrap(True)
        layout.addWidget(hint)

        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(10)
        self.name_edit = LineEdit()
        self.name_edit.setPlaceholderText("HQ edge firewall")
        self.name_edit.setText(base.name)
        self.host_edit = LineEdit()
        self.host_edit.setPlaceholderText("fw-mgmt.example.com or https://10.0.0.1:8443")
        self.host_edit.setText(base.host)
        self.type_combo = FComboBox()
        self.type_combo.addItems(["firewall", "panorama"])
        self.type_combo.setCurrentText(base.device_type)
        self.rulebase_combo = FComboBox()
        self.scope_combo = EditableComboBox()
        self.scope_combo.addItems(base.discovered_scopes or [base.scope])
        self.scope_combo.setText(base.scope)
        self.discover_button = PushButton(icon("SEARCH"), "Discover")
        self.discover_button.clicked.connect(self.discover)
        self.timeout_edit = LineEdit()
        self.timeout_edit.setText(f"{base.timeout:g}")
        self.timeout_edit.setMaximumWidth(90)
        self.ca_edit = LineEdit()
        self.ca_edit.setPlaceholderText("Optional PEM bundle for a private CA")
        self.ca_edit.setText(base.ca_file)
        browse = PushButton(FIF.FOLDER, "Browse")
        browse.clicked.connect(self.choose_ca)

        grid.addWidget(form_label("NAME"), 0, 0)
        grid.addWidget(self.name_edit, 0, 1, 1, 3)
        grid.addWidget(form_label("HOST"), 1, 0)
        grid.addWidget(self.host_edit, 1, 1, 1, 3)
        grid.addWidget(form_label("DEVICE TYPE"), 2, 0)
        grid.addWidget(self.type_combo, 2, 1)
        grid.addWidget(form_label("RULEBASE"), 2, 2)
        grid.addWidget(self.rulebase_combo, 2, 3)
        scope_row = QHBoxLayout()
        scope_row.setSpacing(8)
        scope_row.addWidget(self.scope_combo, 1)
        scope_row.addWidget(self.discover_button)
        grid.addWidget(form_label("VSYS / DEVICE GROUP"), 3, 0)
        grid.addLayout(scope_row, 3, 1, 1, 3)
        ca_row = QHBoxLayout()
        ca_row.setSpacing(8)
        ca_row.addWidget(self.ca_edit, 1)
        ca_row.addWidget(browse)
        grid.addWidget(form_label("TIMEOUT (S)"), 4, 0)
        grid.addWidget(self.timeout_edit, 4, 1)
        grid.addWidget(form_label("TRUSTED CA"), 5, 0)
        grid.addLayout(ca_row, 5, 1, 1, 3)
        self.transport_combo = FComboBox()
        self.transport_combo.addItems([TRANSPORT_LABELS[t] for t in TRANSPORTS])
        self.transport_combo.setCurrentIndex(TRANSPORTS.index(base.transport))
        grid.addWidget(form_label("TRANSPORT"), 6, 0)
        grid.addWidget(self.transport_combo, 6, 1, 1, 3)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 1)
        layout.addLayout(grid)
        self.type_combo.currentTextChanged.connect(lambda _: self._sync_rulebases())
        self._sync_rulebases(base.rulebase)

        auth_card = HeaderCardWidget()
        auth_card.setTitle("Authentication")
        auth_body = QWidget()
        auth_layout = QVBoxLayout(auth_body)
        auth_layout.setContentsMargins(0, 0, 0, 0)
        auth_layout.setSpacing(10)
        self.auth_segment = SegmentedWidget()
        self.auth_segment.addItem("api_key", "API key", lambda: self._set_auth("api_key"))
        self.auth_segment.addItem("credentials", "Username && password", lambda: self._set_auth("credentials"))
        auth_layout.addWidget(self.auth_segment)
        self.auth_stack = QStackedWidget()
        key_page = QWidget()
        key_row = QHBoxLayout(key_page)
        key_row.setContentsMargins(0, 0, 0, 0)
        key_row.setSpacing(8)
        key_row.addWidget(form_label("API KEY"))
        self.key_edit = PasswordLineEdit()
        saved = connection is not None and self.manager.credential_source(connection.id) in {"saved", "session"}
        self.key_edit.setPlaceholderText("Key on file — leave blank to keep it" if saved else "Paste an API key")
        key_row.addWidget(self.key_edit, 1)
        creds_page = QWidget()
        creds_row = QHBoxLayout(creds_page)
        creds_row.setContentsMargins(0, 0, 0, 0)
        creds_row.setSpacing(8)
        creds_row.addWidget(form_label("USERNAME"))
        self.user_edit = LineEdit()
        self.user_edit.setText(base.username)
        creds_row.addWidget(self.user_edit, 1)
        creds_row.addWidget(form_label("PASSWORD"))
        self.password_edit = PasswordLineEdit()
        self.password_edit.setPlaceholderText("Used once, never stored")
        creds_row.addWidget(self.password_edit, 1)
        self.keygen_button = PrimaryPushButton(icon("FINGERPRINT", FIF.ACCEPT), "Generate API key")
        self.keygen_button.clicked.connect(self.generate_key)
        creds_row.addWidget(self.keygen_button)
        self.auth_stack.addWidget(key_page)
        self.auth_stack.addWidget(creds_page)
        auth_layout.addWidget(self.auth_stack)
        self.remember_check = CheckBox("Remember the API key for this Windows user (DPAPI encrypted)")
        self.remember_check.setChecked(base.remember_key)
        if not self.manager.store.available:
            self.remember_check.setEnabled(False)
            self.remember_check.setText("Remember key unavailable: " + self.manager.store.description)
        auth_layout.addWidget(self.remember_check)
        auth_card.viewLayout.addWidget(auth_body)
        layout.addWidget(auth_card)
        self.auth_card = auth_card
        self._set_auth(base.auth_method)

        ssh_card = HeaderCardWidget()
        ssh_card.setTitle("SSH CLI")
        ssh_body = QWidget()
        ssh_layout = QVBoxLayout(ssh_body)
        ssh_layout.setContentsMargins(0, 0, 0, 0)
        ssh_layout.setSpacing(10)
        ssh_hint = CaptionLabel("Used by the SSH transport, or as the fallback when no API key is available or the API "
                                "fails. Only read-only show commands are sent, and the host key must be trusted first.")
        ssh_hint.setObjectName("PageHint")
        ssh_hint.setWordWrap(True)
        ssh_layout.addWidget(ssh_hint)
        ssh_grid = QGridLayout()
        ssh_grid.setHorizontalSpacing(10)
        ssh_grid.setVerticalSpacing(10)
        self.ssh_user_edit = LineEdit()
        self.ssh_user_edit.setPlaceholderText("Read-only administrator")
        self.ssh_user_edit.setText(base.ssh_username)
        self.ssh_port_edit = LineEdit()
        self.ssh_port_edit.setText(str(base.ssh_port))
        self.ssh_port_edit.setMaximumWidth(90)
        ssh_grid.addWidget(form_label("SSH USERNAME"), 0, 0)
        ssh_grid.addWidget(self.ssh_user_edit, 0, 1)
        ssh_grid.addWidget(form_label("PORT"), 0, 2)
        ssh_grid.addWidget(self.ssh_port_edit, 0, 3)
        self.ssh_auth_segment = SegmentedWidget()
        self.ssh_auth_segment.addItem("password", "Password", lambda: self._set_ssh_auth("password"))
        self.ssh_auth_segment.addItem("key_file", "Private key file", lambda: self._set_ssh_auth("key_file"))
        ssh_grid.addWidget(self.ssh_auth_segment, 1, 0, 1, 4)
        ssh_saved = connection is not None and self.manager.ssh_credential_source(connection.id) in {"saved", "session"}
        self.ssh_password_edit = PasswordLineEdit()
        self.ssh_password_edit.setPlaceholderText("Password on file — leave blank to keep it" if ssh_saved
                                                  else "SSH password, or the private key passphrase")
        ssh_grid.addWidget(form_label("PASSWORD"), 2, 0)
        ssh_grid.addWidget(self.ssh_password_edit, 2, 1, 1, 3)
        self.ssh_key_edit = LineEdit()
        self.ssh_key_edit.setPlaceholderText("OpenSSH private key (Ed25519, ECDSA or RSA)")
        self.ssh_key_edit.setText(base.ssh_key_file)
        self.ssh_key_browse = PushButton(FIF.FOLDER, "Browse")
        self.ssh_key_browse.clicked.connect(self.choose_ssh_key)
        ssh_key_row = QHBoxLayout()
        ssh_key_row.setSpacing(8)
        ssh_key_row.addWidget(self.ssh_key_edit, 1)
        ssh_key_row.addWidget(self.ssh_key_browse)
        ssh_grid.addWidget(form_label("PRIVATE KEY"), 3, 0)
        ssh_grid.addLayout(ssh_key_row, 3, 1, 1, 3)
        self.fingerprint_label = QLabel(base.ssh_host_fingerprint or "Not trusted yet")
        self.fingerprint_label.setFont(mono_font(9))
        self.fingerprint_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.fingerprint_label.setStyleSheet(f"color: {TEXT_MUTED if base.ssh_host_fingerprint else STATUS_WARN};")
        ssh_grid.addWidget(form_label("HOST KEY"), 4, 0)
        ssh_grid.addWidget(self.fingerprint_label, 4, 1, 1, 3)
        ssh_grid.setColumnStretch(1, 1)
        ssh_layout.addLayout(ssh_grid)
        self.ssh_remember_check = CheckBox("Remember the SSH password for this Windows user (DPAPI encrypted)")
        self.ssh_remember_check.setChecked(base.ssh_remember_password)
        self.ssh_remember_check.setEnabled(self.manager.store.available)
        ssh_layout.addWidget(self.ssh_remember_check)
        self.trust_button = PushButton(icon("CERTIFICATE", FIF.ACCEPT), "Fetch && Trust Host Key")
        self.trust_button.clicked.connect(self.trust_host_key)
        self.ssh_test_button = PushButton(icon("COMMAND_PROMPT", FIF.WIFI), "Test SSH")
        self.ssh_test_button.clicked.connect(self.test_ssh)
        ssh_layout.addLayout(dialog_button_row(self.trust_button, self.ssh_test_button, None))
        ssh_card.viewLayout.addWidget(ssh_body)
        layout.addWidget(ssh_card)
        self.ssh_card = ssh_card
        self.pinned_fingerprint = base.ssh_host_fingerprint
        self._set_ssh_auth(base.ssh_auth)
        self.transport_combo.currentIndexChanged.connect(lambda _: self._sync_transport())
        self._sync_transport()

        self.enabled_check = CheckBox("Enabled — show on the Analyze page and include in batch tests")
        self.enabled_check.setChecked(base.enabled)
        layout.addWidget(self.enabled_check)
        layout.addStretch(1)

        self.status = QLabel("")
        self.status.setObjectName("StatusLabel")
        self.status.setFont(mono_font(9))
        self.status.setWordWrap(True)
        self.status.setContentsMargins(24, 0, 24, 0)
        outer.addWidget(self.status)

        self.test_button = PushButton(FIF.WIFI, "Test connection")
        self.test_button.clicked.connect(self.test)
        self.cancel_button = PushButton("Cancel")
        self.cancel_button.clicked.connect(self.reject)
        self.save_button = PrimaryPushButton(FIF.SAVE, "Save")
        self.save_button.clicked.connect(self.save)
        buttons = dialog_button_row(self.test_button, None, self.cancel_button, self.save_button)
        buttons.setContentsMargins(24, 0, 24, 0)
        outer.addLayout(buttons)

    # ----- form -----
    def _sync_rulebases(self, preferred: Optional[str] = None):
        current = preferred or self.rulebase_combo.currentText()
        options = ["local"] if self.type_combo.currentText() == "firewall" else ["pre", "post"]
        self.rulebase_combo.clear()
        self.rulebase_combo.addItems(options)
        self.rulebase_combo.setCurrentText(current if current in options else options[0])

    def _set_auth(self, method: str):
        self.auth_method = method
        self.auth_segment.setCurrentItem(method)
        self.auth_stack.setCurrentIndex(0 if method == "api_key" else 1)

    def choose_ca(self):
        path, _ = QFileDialog.getOpenFileName(self, "Trusted CA certificate bundle", "",
                                              "PEM certificates (*.pem *.crt);;All files (*.*)")
        if path:
            self.ca_edit.setText(path)

    def _say(self, text: str, color: str = TEXT_MUTED):
        self.status.setStyleSheet(f"color: {color};")
        self.status.setText(text)

    def _set_busy(self, busy: bool, text: str = ""):
        self._busy = busy
        for widget in (self.test_button, self.save_button, self.cancel_button, self.discover_button, self.keygen_button,
                       self.trust_button, self.ssh_test_button):
            widget.setEnabled(not busy)
        if text:
            self._say(text)

    def reject(self):
        if not self._busy:
            super().reject()

    def _fail(self, message: str):
        self._set_busy(False)
        self._say("✗ " + message, STATUS_FAIL)

    def _set_ssh_auth(self, method: str):
        self.ssh_auth = method
        self.ssh_auth_segment.setCurrentItem(method)
        self.ssh_key_edit.setEnabled(method == "key_file")
        self.ssh_key_browse.setEnabled(method == "key_file")

    def choose_ssh_key(self):
        path, _ = QFileDialog.getOpenFileName(self, "SSH private key", "", "All files (*.*)")
        if path:
            self.ssh_key_edit.setText(path)

    def _ssh_values(self) -> Dict[str, Any]:
        try:
            port = int(self.ssh_port_edit.text().strip() or 22)
            timeout = float(self.timeout_edit.text().strip() or 30)
        except ValueError:
            raise ValueError("SSH port and timeout must be numbers") from None
        password = self.ssh_password_edit.text()
        if not password and self.original is not None:
            password = self.manager.get_ssh_password(self.original.id)
        return {"host": self.host_edit.text().strip(), "user": self.ssh_user_edit.text().strip(), "port": port,
                "password": password, "key_file": self.ssh_key_edit.text().strip() if self.ssh_auth == "key_file" else "",
                "scope": self.scope_combo.text().strip() or "vsys1", "rulebase": self.rulebase_combo.currentText(),
                "timeout": timeout}

    def trust_host_key(self):
        try:
            values = self._ssh_values()
        except ValueError as exc:
            self._say(str(exc), STATUS_FAIL)
            return
        self._set_busy(True, "Reading the SSH host key (no login is attempted)…")

        def ok(payload):
            self._set_busy(False)
            fingerprint, key_type = payload
            if fingerprint == self.pinned_fingerprint:
                self._say(f"✓ Host key already trusted: {fingerprint}", STATUS_OK)
                return
            if confirm_host_key(self, host_label(values["host"]), values["port"], fingerprint, key_type, self.pinned_fingerprint):
                self.pinned_fingerprint = fingerprint
                self.fingerprint_label.setText(fingerprint)
                self.fingerprint_label.setStyleSheet(f"color: {TEXT_MUTED};")
                self._say("✓ Host key trusted. It is pinned to this connection when you save.", STATUS_OK)
            else:
                self._say("Host key not trusted.", STATUS_WARN)
        start_task(self.mw, lambda: fetch_host_key(values["host"], values["port"], min(values["timeout"], 30)), ok, self._fail)

    def _transport(self) -> str:
        return TRANSPORTS[self.transport_combo.currentIndex()]

    def _sync_transport(self):
        transport = self._transport()
        self.auth_card.setVisible(transport != "ssh")
        self.ssh_card.setVisible(transport != "api")
        self.ca_edit.setEnabled(transport != "ssh")
        api = ("Read-only XML API access. HTTPS certificate verification is always enforced; API passwords are used "
               "once to generate a key and never stored.")
        ssh = ("Read-only SSH CLI access. The host key must be trusted before any login; the SSH password stays in "
               "memory unless you choose to remember it with DPAPI.")
        self.hint.setText({"api": api, "ssh": ssh, "auto": api + " If no key is available or the API fails, " +
                           ssh[0].lower() + ssh[1:]}[transport])

    def _use_ssh(self) -> bool:
        """SSH for SSH-only profiles, and for API → SSH profiles that have no API credentials."""
        transport = self._transport()
        if transport != "auto":
            return transport == "ssh"
        try:
            values = self._snapshot()
        except ValueError:
            return False
        return not values["key"] and not (values["user"] and values["password"])

    def _ssh_checked_values(self) -> Optional[Dict[str, Any]]:
        try:
            values = self._ssh_values()
        except ValueError as exc:
            self._say(str(exc), STATUS_FAIL)
            return None
        if not values["user"]:
            self._say("Enter the SSH username.", STATUS_FAIL)
            return None
        if not self.pinned_fingerprint:
            self._say("Fetch and trust the SSH host key first.", STATUS_WARN)
            return None
        if not values["password"] and not values["key_file"]:
            self._say("Enter the SSH password or choose a private key file.", STATUS_FAIL)
            return None
        if values["password"]:
            self._secrets.append(values["password"])
        return values

    def _apply_discovery(self, info, scopes, via="API"):
        self.type_combo.setCurrentText(info["device_type"])
        self._sync_rulebases()
        current = self.scope_combo.text().strip()
        self.scope_combo.clear()
        self.scope_combo.addItems(scopes)
        self.scope_combo.setText(current if current in scopes or not scopes else scopes[0])
        self._discovered = scopes
        kind = "device groups" if info["device_type"] == "panorama" else "VSYS"
        self._say(f"✓ {via} · {info.get('hostname', 'device')} · {info.get('model', '?')} · PAN-OS {info.get('sw-version', '?')} — "
                  f"{len(scopes)} {kind} found", STATUS_OK)

    def _discover_ssh(self):
        values = self._ssh_checked_values()
        if values is None:
            return
        fingerprint = self.pinned_fingerprint
        self._set_busy(True, "Discovering device type and scopes over SSH…")

        def work():
            reader = SSHPolicyReader(values["host"], values["user"], values["password"], values["key_file"], values["port"],
                                     fingerprint, "vsys1", "local", values["timeout"])
            try:
                info = reader.fetch_system_info()
                return info, reader.discover_scopes(info["device_type"])
            finally:
                reader.close()

        def ok(payload):
            self._set_busy(False)
            self._apply_discovery(*payload, via="SSH")
        start_task(self.mw, work, ok, self._fail, self._secrets)

    def test_ssh(self):
        values = self._ssh_checked_values()
        if values is None:
            return
        fingerprint = self.pinned_fingerprint
        self._set_busy(True, "Testing SSH login and a read-only policy read…")

        def work():
            reader = SSHPolicyReader(values["host"], values["user"], values["password"], values["key_file"], values["port"],
                                     fingerprint, values["scope"], values["rulebase"], values["timeout"])
            try:
                return reader.test_connection()
            finally:
                reader.close()

        def ok(outcome):
            self._set_busy(False)
            self.last_test = outcome
            device = outcome["device"]
            text = (f"✓ SSH · {device.get('hostname', 'device')} · {device.get('model', '?')} · PAN-OS {device.get('sw-version', '?')} · "
                    f"{outcome['latency_ms']} ms · {outcome['rule_count']} rules in scope")
            self._say(text + ("\n⚠ " + " ".join(outcome["notes"]) if outcome["notes"] else ""),
                      STATUS_WARN if outcome["notes"] else STATUS_OK)
        start_task(self.mw, work, ok, self._fail, self._secrets)

    def _current_key(self) -> str:
        typed = self.key_edit.text().strip() if self.auth_method == "api_key" else ""
        if typed:
            return typed
        if self.generated_key:
            return self.generated_key
        if self.original is not None:
            return self.manager.get_key(self.original.id)
        return ""

    def _snapshot(self) -> Dict[str, Any]:
        try:
            timeout = float(self.timeout_edit.text().strip() or 30)
        except ValueError:
            raise ValueError("Timeout must be a number of seconds") from None
        return {"host": self.host_edit.text().strip(), "scope": self.scope_combo.text().strip() or "vsys1",
                "rulebase": self.rulebase_combo.currentText(), "ca": self.ca_edit.text().strip() or None,
                "timeout": timeout, "key": self._current_key(),
                "user": self.user_edit.text().strip() if self.auth_method == "credentials" else "",
                "password": self.password_edit.text() if self.auth_method == "credentials" else ""}

    def _key_job(self, values):
        secrets = self._secrets

        def resolve():
            key = values["key"]
            if not key and values["user"] and values["password"]:
                secrets.append(values["password"])
                key = generate_api_key(values["host"], values["user"], values["password"], values["ca"], values["timeout"])
            if not key:
                raise ValueError("Enter an API key, or a username and password, first.")
            secrets.append(key)
            return key
        return resolve

    def _run(self, busy_text, job, on_ok):
        try:
            values = self._snapshot()
        except ValueError as exc:
            self._say(str(exc), STATUS_FAIL)
            return
        self._set_busy(True, busy_text)

        def ok(payload):
            self._set_busy(False)
            on_ok(payload)

        def fail(message):
            self._set_busy(False)
            self._say("✗ " + message, STATUS_FAIL)
        start_task(self.mw, job(values), ok, fail, self._secrets)

    # ----- actions -----
    def generate_key(self):
        if not self.user_edit.text().strip() or not self.password_edit.text():
            self._say("Enter the username and password to generate a key.", STATUS_FAIL)
            return
        job = lambda values: self._key_job({**values, "key": ""})

        def ok(key):
            self.generated_key = key
            self.password_edit.clear()
            self._say(f"✓ API key generated for {self.user_edit.text().strip()}. Save to keep it "
                      f"{'encrypted with DPAPI' if self.remember_check.isChecked() else 'for this session'}.", STATUS_OK)
        self._run("Generating API key…", job, ok)

    def discover(self):
        if self._use_ssh():
            self._discover_ssh()
            return

        def job(values):
            resolve = self._key_job(values)

            def work():
                key = resolve()
                reader = PanOSReader(values["host"], key, values["scope"], values["rulebase"], values["ca"], values["timeout"])
                info = reader.fetch_system_info()
                return key, info, reader.discover_scopes(info["device_type"])
            return work

        def ok(payload):
            key, info, scopes = payload
            if not self.key_edit.text().strip():
                self.generated_key = key
            self._apply_discovery(info, scopes)
        self._run("Discovering device type and scopes…", job, ok)

    def test(self):
        if self._use_ssh():
            self.test_ssh()
            return

        def job(values):
            resolve = self._key_job(values)

            def work():
                key = resolve()
                reader = PanOSReader(values["host"], key, values["scope"], values["rulebase"], values["ca"], values["timeout"])
                return key, reader.test_connection()
            return work

        def ok(payload):
            key, outcome = payload
            if not self.key_edit.text().strip():
                self.generated_key = key
            self.last_test = outcome
            device = outcome["device"]
            text = (f"✓ {device.get('hostname', 'device')} · {device.get('model', '?')} · PAN-OS {device.get('sw-version', '?')} · "
                    f"{outcome['latency_ms']} ms · {outcome['rule_count']} rules in scope")
            self._say(text + ("\n⚠ " + " ".join(outcome["notes"]) if outcome["notes"] else ""),
                      STATUS_WARN if outcome["notes"] else STATUS_OK)
        self._run("Testing connection…", job, ok)

    def save(self):
        try:
            connection = replace(self.original) if self.original else Connection(name="", host="")
            connection.name = self.name_edit.text()
            connection.host = self.host_edit.text()
            connection.device_type = self.type_combo.currentText()
            connection.rulebase = self.rulebase_combo.currentText()
            connection.scope = self.scope_combo.text()
            connection.timeout = self.timeout_edit.text().strip() or 30
            connection.ca_file = self.ca_edit.text().strip()
            connection.auth_method = self.auth_method
            connection.username = self.user_edit.text()
            connection.enabled = self.enabled_check.isChecked()
            connection.transport = TRANSPORTS[self.transport_combo.currentIndex()]
            connection.ssh_username = self.ssh_user_edit.text()
            connection.ssh_port = self.ssh_port_edit.text().strip() or 22
            connection.ssh_auth = self.ssh_auth
            connection.ssh_key_file = self.ssh_key_edit.text().strip() if self.ssh_auth == "key_file" else ""
            connection.ssh_host_fingerprint = self.pinned_fingerprint
            connection.ssh_remember_password = self.ssh_remember_check.isChecked() and self.manager.store.available
            if not connection.ssh_remember_password:
                connection.ssh_password_blob = ""
            connection.remember_key = self.remember_check.isChecked() and self.manager.store.available
            if getattr(self, "_discovered", None):
                connection.discovered_scopes = list(self._discovered)
            if not connection.remember_key:
                connection.key_blob = ""
            typed = self.key_edit.text().strip() if self.auth_method == "api_key" else ""
            if (connection.transport != "ssh" and self.auth_method == "credentials" and self.password_edit.text()
                    and not self.generated_key):
                raise ValueError("Generate the API key (or run Test) before saving; the password itself is never stored.")
            if self.original:
                self.manager.update(connection)
            else:
                self.manager.add(connection)
        except ValueError as exc:
            self._say("✗ " + str(exc), STATUS_FAIL)
            return
        key = typed or self.generated_key
        if not key and self.original is not None and connection.remember_key and not connection.key_blob:
            key = self.manager.get_key(connection.id)
        if key:
            self.manager.set_key(connection.id, key, remember=connection.remember_key)
        ssh_password = self.ssh_password_edit.text()
        if (not ssh_password and self.original is not None and connection.ssh_remember_password
                and not connection.ssh_password_blob and self.manager.ssh_credential_source(connection.id) == "session"):
            ssh_password = self.manager.get_ssh_password(connection.id)
        if ssh_password:
            self.manager.set_ssh_password(connection.id, ssh_password, remember=connection.ssh_remember_password)
        if self.last_test:
            device = self.last_test["device"]
            self.manager.record_test(connection.id, True,
                                     f"{self.last_test['rule_count']} rules · {self.last_test['latency_ms']} ms · "
                                     f"{self.last_test.get('transport', 'api').upper()}", device)
        self.mw.save_connections()
        self.saved_id = connection.id
        self.accept()


class KeyPromptDialog(QDialog):
    """Obtain a key for an existing connection: generate from credentials or paste."""

    def __init__(self, mw: "MainWindow", connection: Connection):
        super().__init__(mw)
        self.mw, self.connection = mw, connection
        self._busy = False
        self._secrets: List[str] = []
        self.setWindowTitle("API key required")
        self.resize(640, 320)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 22)
        layout.setSpacing(12)
        heading = StrongBodyLabel(f"API key for {connection.name}")
        heading.setStyleSheet("font-size: 16px;")
        layout.addWidget(heading)
        sub = CaptionLabel(f"{connection.host} · {connection.scope}/{connection.rulebase}")
        sub.setObjectName("PageHint")
        layout.addWidget(sub)
        self.segment = SegmentedWidget()
        self.segment.addItem("credentials", "Username && password", lambda: self._set_mode("credentials"))
        self.segment.addItem("api_key", "Paste API key", lambda: self._set_mode("api_key"))
        layout.addWidget(self.segment)
        self.stack = QStackedWidget()
        creds = QWidget()
        grid = QGridLayout(creds)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.addWidget(form_label("USERNAME"), 0, 0)
        self.user_edit = LineEdit()
        self.user_edit.setText(connection.username)
        grid.addWidget(self.user_edit, 0, 1)
        grid.addWidget(form_label("PASSWORD"), 1, 0)
        self.password_edit = PasswordLineEdit()
        self.password_edit.setPlaceholderText("Used once to generate a key, never stored")
        grid.addWidget(self.password_edit, 1, 1)
        key_page = QWidget()
        key_row = QHBoxLayout(key_page)
        key_row.setContentsMargins(0, 0, 0, 0)
        key_row.addWidget(form_label("API KEY"))
        self.key_edit = PasswordLineEdit()
        key_row.addWidget(self.key_edit, 1)
        self.stack.addWidget(creds)
        self.stack.addWidget(key_page)
        layout.addWidget(self.stack)
        self.remember_check = CheckBox("Remember for this Windows user (DPAPI encrypted)")
        self.remember_check.setChecked(connection.remember_key)
        self.remember_check.setEnabled(mw.connections.store.available)
        layout.addWidget(self.remember_check)
        self.status = QLabel("")
        self.status.setObjectName("StatusLabel")
        self.status.setFont(mono_font(9))
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        layout.addStretch(1)
        self.cancel_button = PushButton("Cancel")
        self.cancel_button.clicked.connect(self.reject)
        self.ok_button = PrimaryPushButton(FIF.ACCEPT, "Continue")
        self.ok_button.clicked.connect(self.submit)
        layout.addLayout(dialog_button_row(None, self.cancel_button, self.ok_button))
        self._set_mode("credentials" if connection.auth_method == "credentials" else "api_key")

    def _set_mode(self, mode: str):
        self.mode = mode
        self.segment.setCurrentItem(mode)
        self.stack.setCurrentIndex(0 if mode == "credentials" else 1)

    def reject(self):
        if not self._busy:
            super().reject()

    def _finish(self, key: str):
        manager = self.mw.connections
        if self.mode == "credentials":
            self.connection.auth_method = "credentials"
            self.connection.username = self.user_edit.text().strip()
        manager.set_key(self.connection.id, key, remember=self.remember_check.isChecked())
        self.mw.save_connections()
        self.accept()

    def submit(self):
        if self.mode == "api_key":
            key = self.key_edit.text().strip()
            if not key:
                self.status.setText("Paste the API key.")
                return
            self._finish(key)
            return
        user, password = self.user_edit.text().strip(), self.password_edit.text()
        if not user or not password:
            self.status.setText("Enter the username and password.")
            return
        self._secrets.append(password)
        self._busy = True
        self.ok_button.setEnabled(False)
        self.cancel_button.setEnabled(False)
        self.status.setStyleSheet(f"color: {TEXT_MUTED};")
        self.status.setText("Generating API key…")
        c = self.connection

        def ok(key):
            self._busy = False
            self._finish(key)

        def fail(message):
            self._busy = False
            self.ok_button.setEnabled(True)
            self.cancel_button.setEnabled(True)
            self.status.setStyleSheet(f"color: {STATUS_FAIL};")
            self.status.setText("✗ " + message)
        start_task(self.mw, lambda: generate_api_key(c.host, user, password, c.ca_file or None, c.timeout),
                   ok, fail, self._secrets)


class SSHPasswordDialog(QDialog):
    """Collect the SSH password for a connection (memory only unless remembered with DPAPI)."""

    def __init__(self, mw: "MainWindow", connection: Connection):
        super().__init__(mw)
        self.mw, self.connection = mw, connection
        self.setWindowTitle("SSH password required")
        self.resize(620, 300)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 22)
        layout.setSpacing(12)
        heading = StrongBodyLabel(f"SSH login for {connection.name}")
        heading.setStyleSheet("font-size: 16px;")
        layout.addWidget(heading)
        sub = CaptionLabel(f"{host_label(connection.host)}:{connection.ssh_port} · host key "
                           f"{connection.ssh_host_fingerprint or 'not trusted yet'}")
        sub.setObjectName("PageHint")
        layout.addWidget(sub)
        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(10)
        grid.addWidget(form_label("SSH USERNAME"), 0, 0)
        self.user_edit = LineEdit()
        self.user_edit.setText(connection.ssh_username)
        grid.addWidget(self.user_edit, 0, 1)
        grid.addWidget(form_label("PASSWORD"), 1, 0)
        self.password_edit = PasswordLineEdit()
        grid.addWidget(self.password_edit, 1, 1)
        layout.addLayout(grid)
        self.remember_check = CheckBox("Remember for this Windows user (DPAPI encrypted)")
        self.remember_check.setChecked(connection.ssh_remember_password)
        self.remember_check.setEnabled(mw.connections.store.available)
        layout.addWidget(self.remember_check)
        self.status = QLabel("")
        self.status.setObjectName("StatusLabel")
        self.status.setStyleSheet(f"color: {STATUS_FAIL};")
        layout.addWidget(self.status)
        layout.addStretch(1)
        cancel = PushButton("Cancel")
        cancel.clicked.connect(self.reject)
        ok = PrimaryPushButton(FIF.ACCEPT, "Continue")
        ok.clicked.connect(self.submit)
        layout.addLayout(dialog_button_row(None, cancel, ok))

    def submit(self):
        user, password = self.user_edit.text().strip(), self.password_edit.text()
        if not user or not password or any(ord(c) < 32 for c in user):
            self.status.setText("Enter a valid SSH username and the password.")
            return
        try:
            self.connection.ssh_username = user
            self.mw.connections.set_ssh_password(self.connection.id, password, remember=self.remember_check.isChecked())
        except ValueError as exc:
            self.status.setText(str(exc))
            return
        self.mw.save_connections()
        self.accept()


class HygieneSettingsDialog(QDialog):
    """Edit hygiene thresholds as validated JSON."""

    def __init__(self, mw: "MainWindow"):
        super().__init__(mw)
        self.mw = mw
        self.setWindowTitle("Policy hygiene settings")
        self.resize(900, 720)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 20)
        layout.setSpacing(10)
        heading = StrongBodyLabel("Policy hygiene settings")
        heading.setStyleSheet("font-size: 16px;")
        layout.addWidget(heading)
        hint = CaptionLabel(
            "usage: cold-rule thresholds in days · lint: naming regex and permissive-allow checks · lifecycle: temp/test/"
            "owner/ticket/expiration tag patterns · compliance: framework toggles and zone keywords · scoring: weights. "
            f"Saved to {mw.hygiene_path if mw._persist else '(not saved in self-test mode)'}")
        hint.setObjectName("PageHint")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        self.editor = QPlainTextEdit()
        self.editor.setFont(mono_font(9))
        self.editor.setPlainText(json.dumps(mw.hygiene_config, indent=2))
        self.editor.setStyleSheet(f"color: {TEXT_PRIMARY};")
        style_scrollbars(self.editor)
        layout.addWidget(self.editor, 1)
        self.status = QLabel("")
        self.status.setObjectName("StatusLabel")
        self.status.setFont(mono_font(9))
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        reset = PushButton(icon("CANCEL"), "Reset to defaults")
        reset.clicked.connect(lambda: self.editor.setPlainText(json.dumps(hygiene.default_config(), indent=2)))
        validate = PushButton(FIF.ACCEPT, "Validate")
        validate.clicked.connect(self.validate)
        cancel = PushButton("Cancel")
        cancel.clicked.connect(self.reject)
        save = PrimaryPushButton(FIF.SAVE, "Save & apply")
        save.clicked.connect(self.save)
        layout.addLayout(dialog_button_row(reset, validate, None, cancel, save))

    def _parse(self):
        try:
            data = json.loads(self.editor.toPlainText())
        except ValueError as exc:
            raise ValueError(f"Invalid JSON: {exc}") from None
        return hygiene.validate_config(data)

    def validate(self):
        try:
            _, warnings = self._parse()
            self.status.setStyleSheet(f"color: {STATUS_WARN if warnings else STATUS_OK};")
            self.status.setText("✓ Valid." + (" " + " ".join(warnings) if warnings else ""))
        except ValueError as exc:
            self.status.setStyleSheet(f"color: {STATUS_FAIL};")
            self.status.setText("✗ " + str(exc))

    def save(self):
        try:
            config, _ = self._parse()
            if self.mw._persist:
                hygiene.save_config(self.mw.hygiene_path, config)
        except (ValueError, OSError) as exc:
            self.status.setStyleSheet(f"color: {STATUS_FAIL};")
            self.status.setText("✗ " + str(exc))
            return
        self.mw.hygiene_config = config
        self.accept()


# -----------------------------
# Pages
# -----------------------------
class AnalyzePage(QWidget):
    """Configuration, run controls, KPI strip and live status."""

    def __init__(self, mw: "MainWindow"):
        super().__init__(mw)
        self.mw = mw
        self.setObjectName("analyzePage")
        frame = QVBoxLayout(self)
        frame.setContentsMargins(0, 0, 0, 0)
        scroll = ScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")
        content = QWidget()
        content.setObjectName("AnalysisBody")
        content.setStyleSheet("#AnalysisBody { background:transparent; }")
        scroll.setWidget(content)
        style_scrollbars(scroll)
        frame.addWidget(scroll)
        layout = QVBoxLayout(content)
        layout.setContentsMargins(28, 20, 28, 20)
        layout.setSpacing(14)

        heading = QHBoxLayout()
        title = DisplayLabel("Policy analysis")
        title.setStyleSheet(f"color: {TEXT_PRIMARY}; font-size: 26px; font-weight: 700; letter-spacing: -0.5px;")
        heading.addWidget(title)
        heading.addStretch()
        for glyph, text, slot in (
            (FIF.PLAY, "Try offline demo", mw.demo),
            (FIF.HISTORY, "Open report…", mw.open_report),
            (FIF.CERTIFICATE, "Verify files…", mw.verify_files),
        ):
            button = PushButton(glyph, text)
            button.clicked.connect(slot)
            heading.addWidget(button)
        layout.addLayout(heading)
        subtitle = BodyLabel("Read-only assessment   /   Review findings, trace traffic and compare policy changes.")
        subtitle.setStyleSheet(f"color: {TEXT_MUTED};")
        layout.addWidget(subtitle)

        kpi_card, self.stats = kpi_strip(("Rules", "Hygiene score", "High severity", "Findings",
                                          "Merge candidates", "Counters known"))
        self.kpi_card = kpi_card
        kpi_card.hide()

        source_card = HeaderCardWidget()
        source_card.setTitle("01 / Source")
        source_body = QWidget()
        source_layout = QVBoxLayout(source_body)
        source_layout.setContentsMargins(0, 0, 0, 0)
        source_layout.setSpacing(14)

        self.mode_segment = SegmentedWidget()
        self.mode_segment.addItem("api", "Live Device (API / SSH)", lambda: mw.set_mode("api"))
        self.mode_segment.addItem("config", "Configuration File (XML)", lambda: mw.set_mode("config"))
        self.mode_segment.addItem("csv", "CSV Import", lambda: mw.set_mode("csv"))
        self.mode_segment.setCurrentItem(mw.mode)
        source_layout.addWidget(self.mode_segment)

        self.mode_stack = QStackedWidget()
        self.api_panel = self._build_api_panel()
        self.csv_panel = self._build_csv_panel()
        self.config_panel = self._build_config_panel()
        self.mode_stack.addWidget(self.api_panel)
        self.mode_stack.addWidget(self.csv_panel)
        self.mode_stack.addWidget(self.config_panel)
        self.mode_stack.setCurrentIndex({"api": 0, "csv": 1, "config": 2}[mw.mode])
        source_layout.addWidget(self.mode_stack)
        source_card.viewLayout.addWidget(source_body)
        layout.addWidget(source_card)

        output_card = HeaderCardWidget()
        output_card.setTitle("02 / Output & Options")
        output_body = QWidget()
        output_column = QVBoxLayout(output_body)
        output_column.setContentsMargins(0, 0, 0, 0)
        output_column.setSpacing(10)
        output_row = QHBoxLayout()
        output_row.setContentsMargins(0, 0, 0, 0)
        output_row.setSpacing(8)
        output_row.addWidget(form_label("OUTPUT FOLDER"))
        self.output_edit = LineEdit()
        self.output_edit.setText(mw.output_dir)
        self.output_edit.textChanged.connect(lambda text: setattr(mw, "output_dir", text.strip()))
        output_row.addWidget(self.output_edit, 1)
        browse_output = PushButton(FIF.FOLDER, "Browse")
        browse_output.clicked.connect(mw.choose_output_dir)
        output_row.addWidget(browse_output)
        output_column.addLayout(output_row)
        options_row = QHBoxLayout()
        options_row.setSpacing(18)
        self.objects_check = CheckBox("Resolve address, service and application objects")
        self.objects_check.setChecked(mw.resolve_objects)
        self.objects_check.setToolTip("Reads object containers (six read-only config reads per scope over the API or SSH) so "
                                      "shadowing and merges are evaluated on resolved networks, ports and application groups.")
        self.objects_check.stateChanged.connect(lambda _: setattr(mw, "resolve_objects", self.objects_check.isChecked()))
        options_row.addWidget(self.objects_check)
        self.compare_check = CheckBox("Compare with the previous run of the same source")
        self.compare_check.setChecked(mw.compare_previous)
        self.compare_check.setToolTip("Finds the latest earlier audit bundle in the output folder and reports rule and finding drift.")
        self.compare_check.stateChanged.connect(lambda _: setattr(mw, "compare_previous", self.compare_check.isChecked()))
        options_row.addWidget(self.compare_check)
        options_row.addStretch(1)
        output_column.addLayout(options_row)
        output_card.viewLayout.addWidget(output_body)
        layout.addWidget(output_card)

        run_card = HeaderCardWidget()
        run_card.setTitle("03 / Run")
        run_body = QWidget()
        run_layout = QVBoxLayout(run_body)
        run_layout.setContentsMargins(0, 0, 0, 0)
        run_layout.setSpacing(12)

        primary_row = QHBoxLayout()
        primary_row.setSpacing(10)
        self.test_button = PushButton(FIF.WIFI, "Test Connection")
        self.test_button.clicked.connect(mw.test_api_connection)
        self.analyze_button = PrimaryPushButton(FIF.PLAY, "Fetch && Analyze")
        self.analyze_button.clicked.connect(mw.run_analyze)
        self.cancel_button = PushButton(FIF.CANCEL, "Cancel")
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(mw.cancel_analysis)
        primary_row.addWidget(self.test_button)
        primary_row.addWidget(self.analyze_button)
        primary_row.addWidget(self.cancel_button)
        primary_row.addStretch(1)
        self.export_button = PushButton(FIF.DOWNLOAD, "Export reports")
        self.export_button.clicked.connect(mw.export_all)
        self.export_button.setEnabled(False)
        primary_row.addWidget(self.export_button)
        run_layout.addLayout(primary_row)

        secondary_row = QHBoxLayout()
        secondary_row.setSpacing(10)
        for button_icon, text, slot in (
            (FIF.SAVE, "Save Config", mw.save_conf),
            (FIF.SETTING, "Show Config", mw.show_config),
            (FIF.DEVELOPER_TOOLS, "Dependencies", mw.show_dependencies),
            (FIF.VIEW, "Preview Summary", mw.preview_summary),
            (FIF.HELP, "Shortcuts", mw.show_shortcuts),
        ):
            button = PushButton(button_icon, text)
            button.clicked.connect(slot)
            secondary_row.addWidget(button)
        secondary_row.addStretch(1)

        self.progress = IndeterminateProgressBar()
        self.progress.setVisible(False)
        run_layout.addWidget(self.progress)
        self.status_label = QLabel("Ready")
        self.status_label.setObjectName("StatusLabel")
        self.status_label.setFont(mono_font(9))
        self.status_label.setWordWrap(True)
        self.status_label.setTextFormat(Qt.PlainText)
        run_layout.addWidget(self.status_label)

        run_card.viewLayout.addWidget(run_body)
        layout.addWidget(run_card)
        layout.addWidget(kpi_card)
        layout.addLayout(secondary_row)
        layout.addStretch(1)

    def _build_api_panel(self) -> QWidget:
        mw = self.mw
        panel = QWidget()
        column = QVBoxLayout(panel)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(10)

        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(form_label("CONNECTION"))
        self.connection_combo = FComboBox()
        self.connection_combo.setMinimumWidth(300)
        self.connection_combo.currentIndexChanged.connect(mw.on_connection_selected)
        row.addWidget(self.connection_combo, 1)
        new_button = PushButton(FIF.ADD, "New")
        new_button.clicked.connect(mw.add_connection)
        row.addWidget(new_button)
        key_button = PushButton(icon("FINGERPRINT", FIF.ACCEPT), "Credentials…")
        key_button.clicked.connect(lambda: mw.prompt_credentials_for(mw.connections.active_id))
        row.addWidget(key_button)
        manage_button = PushButton(icon("CONNECT", FIF.SETTING), "Manage Connections")
        manage_button.clicked.connect(lambda: mw.switchTo(mw.connections_page))
        row.addWidget(manage_button)
        column.addLayout(row)

        self.connection_info = QLabel("")
        self.connection_info.setObjectName("StatusLabel")
        self.connection_info.setFont(mono_font(9))
        self.connection_info.setWordWrap(True)
        self.connection_info.setTextFormat(Qt.PlainText)
        column.addWidget(self.connection_info)

        options = QHBoxLayout()
        options.setSpacing(10)
        options.addWidget(form_label("SCOPES"))
        self.scope_mode_combo = FComboBox()
        self.scope_mode_combo.addItems(["Every device group / VSYS (one tab each)", "Connection's scope only"])
        self.scope_mode_combo.setCurrentIndex(0 if mw.scope_mode == "all" else 1)
        self.scope_mode_combo.currentIndexChanged.connect(lambda i: setattr(mw, "scope_mode", "all" if i == 0 else "single"))
        options.addWidget(self.scope_mode_combo)
        self.shared_check = CheckBox("Include Panorama shared rules")
        self.shared_check.setChecked(mw.include_shared)
        self.shared_check.stateChanged.connect(lambda _: mw.set_include_shared(self.shared_check.isChecked()))
        options.addWidget(self.shared_check)
        options.addStretch(1)
        column.addLayout(options)
        return panel

    def _build_config_panel(self) -> QWidget:
        mw = self.mw
        panel = QWidget()
        column = QVBoxLayout(panel)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(10)
        row = QHBoxLayout()
        row.setSpacing(8)
        row.addWidget(form_label("CONFIG FILE"))
        self.config_edit = LineEdit()
        self.config_edit.setPlaceholderText("running-config.xml, a named snapshot, or saved 'show config running' output")
        self.config_edit.setText(mw.config_file)
        self.config_edit.textChanged.connect(lambda text: setattr(mw, "config_file", text.strip()))
        row.addWidget(self.config_edit, 1)
        browse = PushButton(FIF.FOLDER, "Browse")
        browse.clicked.connect(mw.choose_config_file)
        row.addWidget(browse)
        column.addLayout(row)
        hint = CaptionLabel("Each VSYS or device group is evaluated separately. XML exports provide objects and hierarchy. "
                            "Hit counts remain unknown. The file’s SHA-256 is recorded in the audit.")
        hint.setObjectName("PageHint")
        hint.setWordWrap(True)
        column.addWidget(hint)
        options = QHBoxLayout()
        self.config_shared_check = CheckBox("Include Panorama shared rules")
        self.config_shared_check.setChecked(mw.include_shared)
        self.config_shared_check.stateChanged.connect(lambda _: mw.set_include_shared(self.config_shared_check.isChecked()))
        options.addWidget(self.config_shared_check)
        options.addStretch(1)
        column.addLayout(options)
        return panel

    def _build_csv_panel(self) -> QWidget:
        mw = self.mw
        panel = QWidget()
        row = QHBoxLayout(panel)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(8)
        row.addWidget(form_label("CSV FILE"))
        self.csv_edit = LineEdit()
        self.csv_edit.setText(mw.csv_file)
        self.csv_edit.textChanged.connect(lambda text: setattr(mw, "csv_file", text.strip()))
        row.addWidget(self.csv_edit, 1)
        browse_csv = PushButton(FIF.FOLDER, "Browse")
        browse_csv.clicked.connect(mw.choose_csv_file)
        row.addWidget(browse_csv)
        return panel

    def set_status(self, text: str):
        self.status_label.setText(text)


class ConnectionsPage(QWidget):
    """Saved API connection profiles with enable toggles, testing and key management."""

    COLUMNS = [("Enabled", 80), ("Active", 64), ("Name", 170), ("Host", 210), ("Scope", 120), ("Rulebase", 80),
               ("Transport", 150), ("Auth", 170), ("Credentials", 300), ("Last test", 260), ("Device", 260)]

    def __init__(self, mw: "MainWindow"):
        super().__init__(mw)
        self.mw = mw
        self.setObjectName("connectionsPage")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 20, 28, 20)
        layout.setSpacing(12)

        hint = CaptionLabel(
            "Click Enabled to toggle a connection. Enabled connections appear on the Analyze page, in Test All and in "
            "policy_cli --all-enabled. Double-click to edit.")
        hint.setObjectName("PageHint")
        layout.addWidget(hint)

        toolbar = SimpleCardWidget()
        bars = QVBoxLayout(toolbar)
        bars.setContentsMargins(16, 10, 16, 10)
        bars.setSpacing(8)
        first, second = QHBoxLayout(), QHBoxLayout()
        first.setSpacing(8)
        second.setSpacing(8)
        add = PrimaryPushButton(FIF.ADD, "Add Connection")
        add.clicked.connect(mw.add_connection)
        first.addWidget(add)
        for button_icon, text, slot, target in (
            (FIF.EDIT, "Edit", mw.edit_connection, first),
            (icon("POWER_BUTTON", FIF.ACCEPT), "Enable / Disable", mw.toggle_connection, first),
            (icon("PIN", FIF.ACCEPT), "Set Active", mw.set_active_connection, first),
            (FIF.DELETE, "Delete", mw.delete_connection, first),
            (FIF.WIFI, "Test", mw.test_selected_connection, second),
            (FIF.SYNC, "Test All Enabled", mw.test_all_enabled, second),
            (icon("FINGERPRINT", FIF.ACCEPT), "Credentials…", mw.key_for_selected, second),
            (icon("BROOM", FIF.CLOSE), "Forget Credentials", mw.forget_selected_key, second),
            (icon("CERTIFICATE", FIF.ACCEPT), "Trust SSH Host Key…", mw.trust_selected_host_key, second),
            (icon("COMMAND_PROMPT", FIF.ACCEPT), "SSH Password…", mw.ssh_password_for_selected, second),
        ):
            button = PushButton(button_icon, text)
            button.clicked.connect(slot)
            target.addWidget(button)
        first.addStretch(1)
        second.addStretch(1)
        self.count_label = CaptionLabel("")
        self.count_label.setStyleSheet(f"color: {TEXT_FAINT};")
        first.addWidget(self.count_label)
        bars.addLayout(first)
        bars.addLayout(second)
        layout.addWidget(toolbar)

        splitter = QSplitter(Qt.Vertical)
        self.table = TableWidget()
        self.table.setColumnCount(len(self.COLUMNS))
        self.table.setHorizontalHeaderLabels([name for name, _ in self.COLUMNS])
        style_table(self.table, [width for _, width in self.COLUMNS])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.itemSelectionChanged.connect(mw.show_connection_detail)
        self.table.cellClicked.connect(mw.on_connection_cell_clicked)
        self.table.itemDoubleClicked.connect(lambda _: mw.edit_connection())
        splitter.addWidget(self.table)

        detail_card = SimpleCardWidget()
        detail_layout = QVBoxLayout(detail_card)
        detail_layout.setContentsMargins(14, 10, 14, 14)
        detail_layout.setSpacing(8)
        title = CaptionLabel("CONNECTION DETAIL")
        title.setStyleSheet(f"color: {TEXT_FAINT}; letter-spacing: 1px;")
        detail_layout.addWidget(title)
        self.detail = TextBrowser()
        self.detail.setObjectName("DetailPane")
        self.detail.setFont(mono_font(9))
        self.detail.setMinimumHeight(150)
        style_scrollbars(self.detail)
        detail_layout.addWidget(self.detail)
        splitter.addWidget(detail_card)
        splitter.setSizes([380, 260])
        layout.addWidget(splitter, 1)


class ScopesPage(QWidget):
    """One row per device group / VSYS evaluated in the last run."""

    COLUMNS = [("Scope", 220), ("Rulebases", 100), ("Status", 92), ("Rules", 80), ("Findings", 90), ("High", 70),
               ("Hygiene", 90), ("Merges", 80), ("Accepted", 90), ("Changes", 90), ("Detail", 380)]

    def __init__(self, mw: "MainWindow"):
        super().__init__(mw)
        self.mw = mw
        self.setObjectName("scopesPage")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 20, 28, 20)
        layout.setSpacing(12)
        kpi_card, self.stats = kpi_strip(("Scopes", "Evaluated", "Failed", "Rules", "Findings", "Lowest hygiene"))
        layout.addWidget(kpi_card)
        self.device_label = QLabel("Run a live analysis to evaluate every device group or VSYS.")
        self.device_label.setObjectName("StatusLabel")
        self.device_label.setFont(mono_font(9))
        layout.addWidget(self.device_label)
        hint = CaptionLabel(
            "Each device group (plus Panorama shared) or VSYS is read and evaluated separately; conclusions never cross "
            "scopes. Double-click a row, or use the scope tabs on any results page, to open it.")
        hint.setObjectName("PageHint")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        self.table = TableWidget()
        self.table.setColumnCount(len(self.COLUMNS))
        self.table.setHorizontalHeaderLabels([name for name, _ in self.COLUMNS])
        style_table(self.table, [width for _, width in self.COLUMNS])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSortingEnabled(True)
        self.table.itemDoubleClicked.connect(mw.open_scope_row)
        layout.addWidget(self.table, 1)


class FindingsPage(QWidget):
    """Findings table with severity filters and an evidence reading pane."""

    def __init__(self, mw: "MainWindow"):
        super().__init__(mw)
        self.mw = mw
        self.setObjectName("findingsPage")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 20, 28, 20)
        layout.setSpacing(12)
        self.scope_tabs = ScopeTabs(mw)
        layout.addWidget(self.scope_tabs)

        toolbar = SimpleCardWidget()
        bar = QHBoxLayout(toolbar)
        bar.setContentsMargins(16, 10, 16, 10)
        bar.setSpacing(10)
        self.search = SearchLineEdit()
        self.search.setPlaceholderText("Search rules and findings…")
        self.search.setMinimumWidth(340)
        self.search.textChanged.connect(mw.on_filter_changed)
        bar.addWidget(self.search)
        self.severity_combo = FComboBox()
        self.severity_combo.addItems(["All severities", "High", "Medium", "Low", "Info"])
        self.severity_combo.currentTextChanged.connect(mw.on_filter_changed)
        bar.addWidget(self.severity_combo)
        self.hide_waived = CheckBox("Hide accepted risks")
        self.hide_waived.stateChanged.connect(mw.on_filter_changed)
        bar.addWidget(self.hide_waived)
        bar.addStretch(1)
        self.count_label = CaptionLabel("")
        self.count_label.setStyleSheet(f"color: {TEXT_FAINT};")
        bar.addWidget(self.count_label)
        layout.addWidget(toolbar)

        splitter = QSplitter(Qt.Vertical)
        self.table = TableWidget()
        self.table.setColumnCount(7)
        self.table.setHorizontalHeaderLabels(["Severity", "Status", "Category", "Scope", "Position", "Rule", "Evidence"])
        style_table(self.table, [90, 150, 170, 130, 70, 220, 380])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSortingEnabled(True)
        self.table.itemSelectionChanged.connect(mw.show_finding)
        self.table.itemDoubleClicked.connect(lambda _: mw.open_selected_finding_rule())
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(mw.finding_menu)
        splitter.addWidget(self.table)

        detail_card = SimpleCardWidget()
        detail_layout = QVBoxLayout(detail_card)
        detail_layout.setContentsMargins(14, 10, 14, 14)
        detail_layout.setSpacing(8)
        detail_title = CaptionLabel("EVIDENCE & RECOMMENDED REVIEW")
        detail_title.setStyleSheet(f"color: {TEXT_FAINT}; letter-spacing: 1px;")
        detail_layout.addWidget(detail_title)
        self.detail = TextBrowser()
        self.detail.setObjectName("DetailPane")
        self.detail.setFont(mono_font(9))
        self.detail.setMinimumHeight(150)
        style_scrollbars(self.detail)
        self.detail.setHtml(
            f"<span style='color:{TEXT_FAINT};'>Select a finding to inspect its evidence, confidence and recommended "
            f"review. Double-click to open the rule; right-click to accept the risk or copy.</span>")
        detail_layout.addWidget(self.detail)
        splitter.addWidget(detail_card)
        splitter.setSizes([520, 220])
        layout.addWidget(splitter, 1)


class HygienePage(QWidget):
    """Health scores, usage/lint/lifecycle/compliance items, tag catalog and density."""

    MODES = [("usage", "Usage"), ("lint", "Lint"), ("lifecycle", "Lifecycle"), ("compliance", "Compliance"),
             ("tags", "Tag Catalog"), ("density", "Density && Top Issues")]

    def __init__(self, mw: "MainWindow"):
        super().__init__(mw)
        self.mw = mw
        self.mode = "usage"
        self.setObjectName("hygienePage")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 20, 28, 20)
        layout.setSpacing(12)
        self.scope_tabs = ScopeTabs(mw)
        layout.addWidget(self.scope_tabs)

        kpi_card, self.stats = kpi_strip(("Health", "Security", "Usage", "Lint", "Lifecycle", "Compliance", "Shadow"), size=16)
        layout.addWidget(kpi_card)
        self.trend_label = CaptionLabel("Run an analysis to score policy hygiene.")
        self.trend_label.setObjectName("PageHint")
        layout.addWidget(self.trend_label)

        toolbar = SimpleCardWidget()
        bars = QVBoxLayout(toolbar)
        bars.setContentsMargins(16, 10, 16, 10)
        bars.setSpacing(8)
        top = QHBoxLayout()
        top.setSpacing(10)
        self.segment = SegmentedWidget()
        for key, label in self.MODES:
            self.segment.addItem(key, label, lambda k=key: mw.set_hygiene_mode(k))
        self.segment.setCurrentItem(self.mode)
        top.addWidget(self.segment, 1)
        settings = PushButton(FIF.SETTING, "Settings")
        settings.clicked.connect(mw.open_hygiene_settings)
        rerun = PushButton(FIF.SYNC, "Re-score")
        rerun.clicked.connect(mw.rerun_hygiene)
        bottom = QHBoxLayout()
        bottom.setSpacing(10)
        self.search = SearchLineEdit()
        self.search.setPlaceholderText("Search rule, code, message…")
        self.search.setMinimumWidth(340)
        self.search.textChanged.connect(lambda _: mw._hygiene_timer.start())
        bottom.addWidget(self.search)
        self.severity_combo = FComboBox()
        self.severity_combo.addItems(["All severities", "Critical", "High", "Medium", "Low", "Info"])
        self.severity_combo.currentTextChanged.connect(lambda _: mw.apply_hygiene_filters())
        bottom.addWidget(self.severity_combo)
        self.hide_waived = CheckBox("Hide accepted risks")
        self.hide_waived.stateChanged.connect(lambda _: mw.apply_hygiene_filters())
        bottom.addWidget(self.hide_waived)
        bottom.addStretch(1)
        self.count_label = CaptionLabel("")
        self.count_label.setStyleSheet(f"color: {TEXT_FAINT};")
        bottom.addWidget(self.count_label)
        bottom.addWidget(settings)
        bottom.addWidget(rerun)
        bars.addLayout(top)
        bars.addLayout(bottom)
        layout.addWidget(toolbar)

        splitter = QSplitter(Qt.Vertical)
        self.stack = QStackedWidget()
        self.items_table = TableWidget()
        self.items_table.setColumnCount(8)
        self.items_table.setHorizontalHeaderLabels(["Severity", "Status", "Code", "Title", "Scope", "Position", "Rule", "Message"])
        style_table(self.items_table, [96, 150, 130, 220, 120, 70, 200, 400])
        self.items_table.horizontalHeader().setStretchLastSection(True)
        self.items_table.setSortingEnabled(True)
        self.items_table.itemSelectionChanged.connect(mw.show_hygiene_item)
        self.items_table.itemDoubleClicked.connect(lambda _: mw.open_selected_hygiene_rule())
        self.items_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.items_table.customContextMenuRequested.connect(mw.hygiene_menu)
        self.tags_table = TableWidget()
        self.tags_table.setColumnCount(7)
        self.tags_table.setHorizontalHeaderLabels(["Tag", "Class", "Uses", "Enabled", "Disabled", "Suggested", "Reason"])
        style_table(self.tags_table, [230, 110, 70, 80, 80, 110, 380])
        self.tags_table.horizontalHeader().setStretchLastSection(True)
        self.tags_table.setSortingEnabled(True)
        self.tags_table.itemSelectionChanged.connect(mw.show_hygiene_tag)
        self.metrics_table = TableWidget()
        self.metrics_table.setColumnCount(3)
        self.metrics_table.setHorizontalHeaderLabels(["Section", "Metric", "Value"])
        style_table(self.metrics_table, [160, 320, 400])
        self.metrics_table.horizontalHeader().setStretchLastSection(True)
        for table in (self.items_table, self.tags_table, self.metrics_table):
            self.stack.addWidget(table)
        splitter.addWidget(self.stack)

        detail_card = SimpleCardWidget()
        detail_layout = QVBoxLayout(detail_card)
        detail_layout.setContentsMargins(14, 10, 14, 14)
        detail_layout.setSpacing(8)
        title = CaptionLabel("HYGIENE DETAIL")
        title.setStyleSheet(f"color: {TEXT_FAINT}; letter-spacing: 1px;")
        detail_layout.addWidget(title)
        self.detail = TextBrowser()
        self.detail.setObjectName("DetailPane")
        self.detail.setFont(mono_font(9))
        self.detail.setMinimumHeight(80)
        style_scrollbars(self.detail)
        detail_layout.addWidget(self.detail)
        splitter.addWidget(detail_card)
        splitter.setSizes([470, 200])
        layout.addWidget(splitter, 1)


class RulesPage(QWidget):
    """Full normalized rule view."""

    def __init__(self, mw: "MainWindow"):
        super().__init__(mw)
        self.mw = mw
        self.setObjectName("rulesPage")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 20, 28, 20)
        layout.setSpacing(12)
        self.scope_tabs = ScopeTabs(mw)
        layout.addWidget(self.scope_tabs)

        toolbar = SimpleCardWidget()
        bar = QHBoxLayout(toolbar)
        bar.setContentsMargins(16, 10, 16, 10)
        bar.setSpacing(10)
        self.search = SearchLineEdit()
        self.search.setPlaceholderText("Search rules…")
        self.search.setMinimumWidth(340)
        self.search.textChanged.connect(mw.on_rules_search_changed)
        bar.addWidget(self.search)
        hint = CaptionLabel("Double-click a rule for its complete detail, resolved objects and every finding; right-click for more.")
        hint.setObjectName("PageHint")
        bar.addWidget(hint)
        bar.addStretch(1)
        layout.addWidget(toolbar)

        self.table = TableWidget()
        self.table.setColumnCount(len(RULE_COLUMNS))
        self.table.setHorizontalHeaderLabels([name for name, _ in RULE_COLUMNS])
        style_table(self.table, [width for _, width in RULE_COLUMNS])
        self.table.setSortingEnabled(True)
        self.table.itemDoubleClicked.connect(mw.show_rule_details)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(mw.rule_menu)
        layout.addWidget(self.table, 1)


class MergesPage(QWidget):
    """Merge candidates with ordering assessment."""

    def __init__(self, mw: "MainWindow"):
        super().__init__(mw)
        self.mw = mw
        self.setObjectName("mergesPage")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 20, 28, 20)
        layout.setSpacing(12)
        self.scope_tabs = ScopeTabs(mw)
        layout.addWidget(self.scope_tabs)
        hint = CaptionLabel(
            "Candidates require review against the complete effective policy. Double-click for full details.")
        hint.setObjectName("PageHint")
        layout.addWidget(hint)
        self.table = TableWidget()
        self.table.setColumnCount(4)
        self.table.setHorizontalHeaderLabels(["Scope", "Source rules", "Confidence", "Ordering assessment"])
        style_table(self.table, [160, 340, 100, 480])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSortingEnabled(True)
        self.table.itemDoubleClicked.connect(mw.show_merge_details)
        layout.addWidget(self.table, 1)


class OverviewPage(QWidget):
    """Coverage, analytics and data-quality overview."""

    def __init__(self, mw: "MainWindow"):
        super().__init__(mw)
        self.setObjectName("overviewPage")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 20, 28, 20)
        layout.setSpacing(12)
        self.scope_tabs = ScopeTabs(mw)
        layout.addWidget(self.scope_tabs)
        hint = CaptionLabel(
            "Scope boundaries and counter coverage. An empty rulebase is a valid result, "
            "not proof of a complete effective policy.")
        hint.setObjectName("PageHint")
        layout.addWidget(hint)
        self.table = TableWidget()
        self.table.setColumnCount(4)
        self.table.setHorizontalHeaderLabels(["Category", "Metric", "Value", "Description"])
        style_table(self.table, [140, 200, 160, 420])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSortingEnabled(False)
        layout.addWidget(self.table, 1)



def status_item(waiver_id: str) -> "SortItem":
    """Status cell: accepted risk (with waiver id) or open."""
    item = SortItem(f"accepted · {waiver_id}" if waiver_id else "open", 1 if waiver_id else 0)
    item.setForeground(QColor(STATUS_OK if waiver_id else TEXT_FAINT))
    if waiver_id:
        item.setToolTip(f"Accepted risk under waiver {waiver_id}; excluded from CI thresholds, still reported.")
    return item


def make_menu(parent, entries) -> RoundMenu:
    """Context menu from (icon, text, slot) entries; None adds a separator."""
    menu = RoundMenu(parent=parent)
    for entry in entries:
        if entry is None:
            menu.addSeparator()
            continue
        fluent_icon, text, slot = entry
        action = QAction(fluent_icon.icon(), text, menu)
        action.triggered.connect(slot)
        menu.addAction(action)
    return menu


def table_text(table: QTableWidget, row: int) -> str:
    headers = [table.horizontalHeaderItem(c).text() if table.horizontalHeaderItem(c) else "" for c in range(table.columnCount())]
    values = [table.item(row, c).text() if table.item(row, c) else "" for c in range(table.columnCount())]
    return "\n".join(f"{h}: {v}" for h, v in zip(headers, values))


def copy_text(text: str) -> None:
    QGuiApplication.clipboard().setText(text)


def section_card(title: str) -> tuple:
    """A titled card and its body layout."""
    card = SimpleCardWidget()
    layout = QVBoxLayout(card)
    layout.setContentsMargins(16, 12, 16, 14)
    layout.setSpacing(8)
    label = CaptionLabel(title.upper())
    font = QFont("Segoe UI", 8)
    font.setLetterSpacing(QFont.AbsoluteSpacing, 1.4)
    label.setFont(font)
    label.setStyleSheet(f"color: {TEXT_FAINT};")
    layout.addWidget(label)
    return card, layout


def mini_table(columns, widths=None) -> TableWidget:
    table = TableWidget()
    table.setColumnCount(len(columns))
    table.setHorizontalHeaderLabels(columns)
    style_table(table, widths)
    table.horizontalHeader().setStretchLastSection(True)
    table.verticalHeader().setDefaultSectionSize(26)
    return table


class WaiverDialog(QDialog):
    """Create or edit an accepted-risk waiver. The waiver is validated before it is saved."""

    def __init__(self, mw: "MainWindow", waiver: Waiver, title: str = "Accept risk", context: str = ""):
        super().__init__(mw)
        self.mw, self.original = mw, waiver
        self.saved: Optional[Waiver] = None
        self.setWindowTitle(title)
        self.resize(780, 700)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(12)
        heading = StrongBodyLabel(title)
        heading.setStyleSheet("font-size: 16px;")
        layout.addWidget(heading)
        hint = CaptionLabel("A waiver documents an accepted risk with an owner, an approver and an expiry. The item stays in "
                            "every report, marked as accepted, and is excluded from CI thresholds until the waiver expires.")
        hint.setObjectName("PageHint")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        if context:
            label = QLabel(context)
            label.setFont(mono_font(9))
            label.setWordWrap(True)
            label.setStyleSheet(f"color: {TEXT_MUTED};")
            layout.addWidget(label)

        target = HeaderCardWidget()
        target.setTitle("Target")
        body = QWidget()
        grid = QGridLayout(body)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(8)
        self.mode = SegmentedWidget()
        self.mode.addItem("item", "This item only", lambda: self._set_mode("item"))
        self.mode.addItem("pattern", "Rule / code pattern", lambda: self._set_mode("pattern"))
        grid.addWidget(self.mode, 0, 0, 1, 4)
        self.item_edit, self.rule_edit, self.scope_edit = LineEdit(), LineEdit(), LineEdit()
        self.code_edit, self.source_edit = LineEdit(), LineEdit()
        self.item_edit.setReadOnly(True)
        self.rule_edit.setPlaceholderText("Rule name or pattern, e.g. TEMP-*")
        self.scope_edit.setPlaceholderText("Optional, e.g. vsys1/local or DG-*/pre")
        self.code_edit.setPlaceholderText("Hygiene code or finding category, e.g. SEC003 or Broad allow")
        self.source_edit.setPlaceholderText("Optional: only results whose source contains this text (host name)")
        for row, (label, edit) in enumerate((("ITEM ID", self.item_edit), ("RULE", self.rule_edit), ("SCOPE", self.scope_edit),
                                             ("CODE / CATEGORY", self.code_edit), ("SOURCE CONTAINS", self.source_edit)), 1):
            grid.addWidget(form_label(label), row, 0)
            grid.addWidget(edit, row, 1, 1, 3)
        note = CaptionLabel("Patterns accept * and ? wildcards. Every filled-in field must match.")
        note.setObjectName("PageHint")
        grid.addWidget(note, 6, 1, 1, 3)
        grid.setColumnStretch(1, 1)
        target.viewLayout.addWidget(body)
        layout.addWidget(target)

        acceptance = HeaderCardWidget()
        acceptance.setTitle("Acceptance")
        body = QWidget()
        grid = QGridLayout(body)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(8)
        self.justification = QPlainTextEdit()
        self.justification.setPlaceholderText("Why the risk is accepted, compensating controls, and the remediation plan")
        self.justification.setFixedHeight(86)
        self.owner_edit, self.approver_edit, self.ticket_edit, self.notes_edit = LineEdit(), LineEdit(), LineEdit(), LineEdit()
        self.owner_edit.setPlaceholderText("Accountable owner")
        self.approver_edit.setPlaceholderText("Risk approver (e.g. CISO delegate)")
        self.ticket_edit.setPlaceholderText("Change or risk ticket, e.g. CHG0012345")
        self.expiry = CalendarPicker()
        quick = QHBoxLayout()
        quick.setSpacing(6)
        quick.addWidget(self.expiry)
        for days in (30, 90, 180, 365):
            button = PushButton(f"+{days} d")
            button.clicked.connect(lambda _=False, d=days: self.expiry.setDate(QDate.currentDate().addDays(d)))
            quick.addWidget(button)
        quick.addStretch(1)
        grid.addWidget(form_label("JUSTIFICATION"), 0, 0, Qt.AlignTop)
        grid.addWidget(self.justification, 0, 1, 1, 3)
        grid.addWidget(form_label("OWNER"), 1, 0)
        grid.addWidget(self.owner_edit, 1, 1)
        grid.addWidget(form_label("APPROVED BY"), 1, 2)
        grid.addWidget(self.approver_edit, 1, 3)
        grid.addWidget(form_label("TICKET"), 2, 0)
        grid.addWidget(self.ticket_edit, 2, 1)
        grid.addWidget(form_label("EXPIRES"), 3, 0)
        grid.addLayout(quick, 3, 1, 1, 3)
        grid.addWidget(form_label("NOTES"), 4, 0)
        grid.addWidget(self.notes_edit, 4, 1, 1, 3)
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 1)
        acceptance.viewLayout.addWidget(body)
        layout.addWidget(acceptance)
        layout.addStretch(1)
        self.status = QLabel("")
        self.status.setObjectName("StatusLabel")
        self.status.setFont(mono_font(9))
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        cancel = PushButton("Cancel")
        cancel.clicked.connect(self.reject)
        save = PrimaryPushButton(FIF.SAVE, "Save waiver")
        save.clicked.connect(self.save)
        layout.addLayout(dialog_button_row(None, cancel, save))

        self.item_edit.setText(waiver.item_id)
        self.rule_edit.setText(waiver.rule)
        self.scope_edit.setText(waiver.scope)
        self.code_edit.setText(waiver.code)
        self.source_edit.setText(waiver.source)
        self.justification.setPlainText(waiver.justification)
        self.owner_edit.setText(waiver.owner)
        self.approver_edit.setText(waiver.approved_by)
        self.ticket_edit.setText(waiver.ticket)
        self.notes_edit.setText(waiver.notes)
        expires = QDate.fromString(waiver.expires[:10], "yyyy-MM-dd")
        self.expiry.setDate(expires if expires.isValid() else QDate.currentDate().addDays(90))
        self._item_id = waiver.item_id
        self._set_mode("item" if waiver.item_id else "pattern")

    def _set_mode(self, mode: str):
        self.mode.setCurrentItem(mode)
        self.item_edit.setText(self._item_id if mode == "item" else "")
        self.item_edit.setEnabled(mode == "item" and bool(self._item_id))

    def save(self):
        expires = self.expiry.getDate()
        waiver = replace(self.original, item_id=self.item_edit.text().strip(), rule=self.rule_edit.text().strip(),
                         scope=self.scope_edit.text().strip(), code=self.code_edit.text().strip(),
                         source=self.source_edit.text().strip(), justification=self.justification.toPlainText().strip(),
                         owner=self.owner_edit.text().strip(), approved_by=self.approver_edit.text().strip(),
                         ticket=self.ticket_edit.text().strip(), notes=self.notes_edit.text().strip(),
                         expires=expires.toString("yyyy-MM-dd") if expires.isValid() else "")
        try:
            waiver.validate()
        except ValueError as exc:
            self.status.setStyleSheet(f"color: {STATUS_FAIL};")
            self.status.setText("✗ " + str(exc))
            return
        self.saved = waiver
        self.accept()


class RuleDetailDialog(QDialog):
    """Rule 360: every field, resolved objects, usage, and every finding, hygiene item and waiver for one rule."""

    def __init__(self, mw: "MainWindow", result, rule: RuleLike):
        super().__init__(mw)
        self.mw, self.result, self.rule = mw, result, rule
        self.setWindowTitle(f"Rule — {rule.name}")
        self.resize(1040, 760)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 18)
        layout.setSpacing(10)
        scope = f"{rule.scope}/{rule.location or 'local'}"
        heading = StrongBodyLabel(rule.name)
        heading.setStyleSheet("font-size: 17px;")
        layout.addWidget(heading)
        state = "disabled" if rule.disabled else "enabled"
        color = STATUS_OK if rule.action == "allow" else STATUS_FAIL
        sub = QLabel(f"<span style='color:{TEXT_FAINT}'>position {rule.position} · {html.escape(scope)} · </span>"
                     f"<span style='color:{color}'>{html.escape(rule.action)}</span>"
                     f"<span style='color:{TEXT_FAINT}'> · {state}"
                     + (f" · uuid {html.escape(rule.uuid)}" if rule.uuid else "") + "</span>")
        sub.setFont(mono_font(9))
        layout.addWidget(sub)
        self.findings = [f for f in result.findings if f.scope == scope and f.rule == rule.name]
        report = getattr(result, "hygiene", None)
        self.items = [i for i in report.items if i.scope == scope and i.rule == rule.name] if report else []
        self.viewer = TextBrowser()
        self.viewer.setObjectName("DetailPane")
        self.viewer.setFont(mono_font(9))
        self.viewer.setOpenLinks(False)
        style_scrollbars(self.viewer)
        self.viewer.setHtml(self._html())
        layout.addWidget(self.viewer, 1)
        copy = PushButton(FIF.COPY, "Copy as text")
        copy.clicked.connect(lambda: (copy_text(self.as_text()), mw.notify("success", "Copied", "Rule detail copied.", 2000)))
        accept = PushButton(icon("CERTIFICATE", FIF.ACCEPT), "Accept risk for this rule…")
        accept.setEnabled(bool(self.findings or self.items))
        accept.clicked.connect(self._accept_rule)
        close = PrimaryPushButton("Close")
        close.clicked.connect(self.accept)
        trace = PushButton(FIF.PLAY, "Try a flow…")
        trace.clicked.connect(lambda: (self.accept(), mw.trace_rule(rule)))
        layout.addLayout(dialog_button_row(copy, trace, accept, None, close))

    def _accept_rule(self):
        self.accept()
        self.mw.accept_risk_for_rule(self.rule)

    def _resolved(self, field_name: str, values: List[str]) -> str:
        store = getattr(self.result, "objects", None)
        if store is None or field_name not in ("source", "destination", "service", "application"):
            return ""
        resolver = store.resolver(self.rule.scope)
        return "<br>".join(f"{html.escape(v)} → {html.escape(resolver.describe(field_name, v))}" for v in values if v != "any")

    def _html(self) -> str:
        r = self.rule
        cell = "padding:3px 10px 3px 0; vertical-align:top;"
        head = f"color:{TEXT_FAINT}; letter-spacing:1px; padding:3px 10px 3px 0;"
        rows = []
        for label, name in (("FROM ZONE", "fromzone"), ("TO ZONE", "tozone"), ("SOURCE", "source"), ("DESTINATION", "destination"),
                            ("APPLICATION", "application"), ("SERVICE", "service"), ("SOURCE USER", "source_user"),
                            ("URL CATEGORY", "url_category"), ("SOURCE DEVICE", "source_device"),
                            ("DESTINATION DEVICE", "destination_device")):
            values = list(getattr(r, name))
            negated = (name == "source" and r.negate_source) or (name == "destination" and r.negate_destination)
            resolved = self._resolved(name, values)
            rows.append(f"<tr><td style='{head}'>{label}</td><td style='{cell} color:{TEXT_PRIMARY};'>"
                        f"{'NOT ' if negated else ''}{html.escape(', '.join(values))}</td>"
                        f"<td style='{cell} color:{TEXT_MUTED};'>{resolved}</td></tr>")
        body = [f"<div style='font-family:\"Cascadia Mono\",Consolas,monospace;'>",
                f"<p style='color:{SIGNAL}; letter-spacing:1px;'>MATCH</p><table>{''.join(rows)}</table>"]
        behavior = [("ACTION", r.action), ("SECURITY PROFILE", r.profile_setting or "none recorded"),
                    ("LOG SETTING", r.log_setting or "—"),
                    ("LOG AT START / END", " / ".join({True: "yes", False: "no", None: "unknown"}[v] for v in (r.log_start, r.log_end))),
                    ("SCHEDULE", r.schedule or "none"), ("RULE TYPE", r.rule_type), ("TAGS", ", ".join(r.tags) or "none"),
                    ("DESCRIPTION", r.description or "—"),
                    ("OTHER QUALIFIERS", ", ".join(sorted(r.extra_qualifiers)) or "none"),
                    ("INCOMPLETE DATA", ", ".join(r.incomplete_fields) or "none")]
        body.append(f"<p style='color:{SIGNAL}; letter-spacing:1px;'>BEHAVIOR</p><table>" + "".join(
            f"<tr><td style='{head}'>{k}</td><td style='{cell} color:{TEXT_MUTED};'>{html.escape(str(v))}</td></tr>"
            for k, v in behavior) + "</table>")
        usage = [("HIT COUNT", "unknown" if r.hits_total is None else r.hits_total), ("LAST HIT", r.last_hit or "—"),
                 ("FIRST HIT", r.first_hit or "—"), ("COUNTER SINCE", r.counter_since or "unknown"),
                 ("CREATED", r.created or "unknown"), ("MODIFIED", r.modified or "unknown")]
        body.append(f"<p style='color:{SIGNAL}; letter-spacing:1px;'>USAGE</p><table>" + "".join(
            f"<tr><td style='{head}'>{k}</td><td style='{cell} color:{TEXT_MUTED};'>{html.escape(str(v))}</td></tr>"
            for k, v in usage) + "</table>")
        relations = []
        for shadow in self.result.shadows:
            if shadow.scope == f"{r.scope}/{r.location or 'local'}":
                if shadow.shadowed_rule == r.name:
                    relations.append(f"Shadowed by '{shadow.shadowing_rule}' (position {shadow.shadowing_position}) — {shadow.reason}")
                elif shadow.shadowing_rule == r.name:
                    relations.append(f"Shadows '{shadow.shadowed_rule}' (position {shadow.shadowed_position})")
        for merge in self.result.merges:
            if r.name in merge.source_rules and merge.scope == f"{r.scope}/{r.location or 'local'}":
                relations.append(f"Merge candidate with {', '.join(n for n in merge.source_rules if n != r.name)} "
                                 f"({merge.confidence} confidence; {merge.notes})")
        if relations:
            body.append(f"<p style='color:{SIGNAL}; letter-spacing:1px;'>RELATIONSHIPS</p>" + "".join(
                f"<p style='color:{TEXT_MUTED}; margin:2px 0;'>• {html.escape(x)}</p>" for x in relations))

        def entries(title, items, label):
            if not items:
                return f"<p style='color:{SIGNAL}; letter-spacing:1px;'>{title}</p><p style='color:{TEXT_FAINT};'>None.</p>"
            parts = [f"<p style='color:{SIGNAL}; letter-spacing:1px;'>{title} ({len(items)})</p>"]
            for item in sorted(items, key=lambda i: SEVERITY_RANK.get(i.severity, 9)):
                waived = getattr(item, "waiver", "")
                parts.append(
                    f"<p style='margin:6px 0 0 0;'><span style='color:{SEVERITY_COLORS.get(item.severity, TEXT_MUTED)}; font-weight:700;'>"
                    f"{html.escape(item.severity.upper())}</span> <span style='color:{TEXT_PRIMARY};'>{html.escape(label(item))}</span>"
                    + (f" <span style='color:{STATUS_OK};'>· accepted {html.escape(waived)}</span>" if waived else "")
                    + f"<br><span style='color:{TEXT_MUTED};'>{html.escape(item.message if hasattr(item, 'message') else item.evidence)}</span>"
                    f"<br><span style='color:{TEXT_FAINT};'>→ {html.escape(item.recommendation)}</span></p>")
            return "".join(parts)
        body.append(entries("FINDINGS", self.findings, lambda f: f.category))
        body.append(entries("HYGIENE", self.items, lambda i: f"{i.code} {i.title}"))
        body.append("</div>")
        return "".join(body)

    def as_text(self) -> str:
        r = self.rule
        lines = [f"Rule: {r.name}", f"Scope: {r.scope}/{r.location or 'local'}  Position: {r.position}  Action: {r.action}  "
                 f"{'Disabled' if r.disabled else 'Enabled'}"]
        for name in ("fromzone", "tozone", "source", "destination", "application", "service", "source_user", "url_category"):
            lines.append(f"{name}: {', '.join(getattr(r, name))}")
        lines.append(f"tags: {', '.join(r.tags)}  hits: {r.hits_total}  last hit: {r.last_hit or '-'}")
        for f in self.findings:
            lines.append(f"[{f.severity}] {f.category}: {f.evidence}" + (f" (accepted {f.waiver})" if f.waiver else ""))
        for i in self.items:
            lines.append(f"[{i.severity}] {i.code} {i.title}: {i.message}" + (f" (accepted {i.waiver})" if i.waiver else ""))
        return "\n".join(lines)


class DashboardPage(QWidget):
    """Visual summary of the selected scope: health ring, dimensions, severity mix, top issues, compliance, drift, risk."""

    def __init__(self, mw: "MainWindow"):
        super().__init__(mw)
        self.mw = mw
        self.setObjectName("dashboardPage")
        outer = QVBoxLayout(self)
        outer.setContentsMargins(28, 20, 28, 12)
        outer.setSpacing(12)
        self.scope_tabs = ScopeTabs(mw)
        outer.addWidget(self.scope_tabs)
        self.headline = QLabel("Run an analysis, or open a saved report, to see the dashboard.")
        self.headline.setObjectName("StatusLabel")
        self.headline.setFont(mono_font(9))
        top = QHBoxLayout()
        self.headline.setWordWrap(True)
        self.headline.setTextFormat(Qt.PlainText)
        top.addWidget(self.headline, 1)
        self.review_button = PushButton(FIF.FLAG, "Review queue")
        self.review_button.clicked.connect(lambda: mw.switchTo(mw.review_page))
        top.addWidget(self.review_button)
        trace = PushButton(FIF.PLAY, "Traffic Lab")
        trace.clicked.connect(lambda: mw.switchTo(mw.traffic_page))
        top.addWidget(trace)
        outer.addLayout(top)
        scroll = ScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setStyleSheet("QScrollArea { background: transparent; border: none; }")
        body = QWidget()
        body.setObjectName("DashboardBody")
        body.setStyleSheet("#DashboardBody { background: transparent; }")
        scroll.setWidget(body)
        scroll.viewport().setStyleSheet("background: transparent;")
        style_scrollbars(scroll)
        outer.addWidget(scroll, 1)
        grid = QGridLayout(body)
        grid.setContentsMargins(0, 0, 8, 8)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(12)

        ring_card, ring_layout = section_card("Policy health")
        self.ring = ScoreRing(diameter=164)
        ring_layout.addWidget(self.ring, 0, Qt.AlignHCenter)
        self.ring_note = CaptionLabel("")
        self.ring_note.setObjectName("PageHint")
        self.ring_note.setAlignment(Qt.AlignCenter)
        self.ring_note.setWordWrap(True)
        ring_layout.addWidget(self.ring_note)
        grid.addWidget(ring_card, 0, 0)

        dims_card, dims_layout = section_card("Health by dimension · click to drill in")
        self.dimensions = BarList(label_width=110)
        self.dimensions.clicked.connect(mw.drill_dimension)
        dims_layout.addWidget(self.dimensions)
        dims_layout.addStretch(1)
        grid.addWidget(dims_card, 0, 1)

        sev_card, sev_layout = section_card("Severity mix · click to filter")
        sev_layout.addWidget(form_label("FINDINGS"))
        self.finding_bar = SeverityBar()
        self.finding_bar.clicked.connect(mw.drill_finding_severity)
        sev_layout.addWidget(self.finding_bar)
        sev_layout.addWidget(form_label("HYGIENE ITEMS"))
        self.hygiene_bar = SeverityBar()
        self.hygiene_bar.clicked.connect(mw.drill_hygiene_severity)
        sev_layout.addWidget(self.hygiene_bar)
        self.counts = BarList(label_width=130, maximum=None)
        sev_layout.addWidget(self.counts)
        sev_layout.addStretch(1)
        grid.addWidget(sev_card, 0, 2)

        issues_card, issues_layout = section_card("Top issues · double-click to open")
        self.issues = mini_table(["Severity", "Code", "Issue", "Rules", "Example"], [100, 110, 250, 60, 200])
        self.issues.setMinimumHeight(250)
        self.issues.itemDoubleClicked.connect(mw.open_top_issue)
        issues_layout.addWidget(self.issues)
        grid.addWidget(issues_card, 1, 0, 1, 2)

        compliance_card, compliance_layout = section_card("Compliance control mapping (heuristic)")
        self.compliance = mini_table(["Framework", "Control", "Worst", "Rules"], [150, 86, 86, 50])
        self.compliance.setMinimumHeight(250)
        self.compliance.itemDoubleClicked.connect(mw.open_compliance_control)
        compliance_layout.addWidget(self.compliance)
        grid.addWidget(compliance_card, 1, 2)

        changes_card, changes_layout = section_card("Changes since baseline")
        self.changes = BarList(label_width=130, maximum=None)
        self.changes.clicked.connect(lambda _: mw.switchTo(mw.changes_page))
        changes_layout.addWidget(self.changes)
        self.changes_note = CaptionLabel("")
        self.changes_note.setObjectName("PageHint")
        self.changes_note.setWordWrap(True)
        changes_layout.addWidget(self.changes_note)
        changes_layout.addStretch(1)
        grid.addWidget(changes_card, 2, 0)

        risk_card, risk_layout = section_card("Accepted risk")
        self.risk = BarList(label_width=130, maximum=None)
        self.risk.clicked.connect(lambda _: mw.switchTo(mw.risk_page))
        risk_layout.addWidget(self.risk)
        self.risk_note = CaptionLabel("")
        self.risk_note.setObjectName("PageHint")
        self.risk_note.setWordWrap(True)
        risk_layout.addWidget(self.risk_note)
        risk_layout.addStretch(1)
        grid.addWidget(risk_card, 2, 1)

        evidence_card, evidence_layout = section_card("Evidence")
        self.evidence = QLabel("")
        self.evidence.setFont(mono_font(8))
        self.evidence.setWordWrap(True)
        self.evidence.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.evidence.setStyleSheet(f"color: {TEXT_MUTED};")
        evidence_layout.addWidget(self.evidence)
        evidence_layout.addStretch(1)
        grid.addWidget(evidence_card, 2, 2)
        for column in range(3):
            grid.setColumnStretch(column, 1)
        grid.setRowStretch(3, 1)


class ChangesPage(QWidget):
    """Drift against a baseline audit bundle: rules added/removed/modified/moved/renamed, findings new/resolved."""

    MODES = [("all", "All"), ("rule", "Rules"), ("finding", "Findings"), ("hygiene", "Hygiene")]

    def __init__(self, mw: "MainWindow"):
        super().__init__(mw)
        self.mw = mw
        self.mode = "all"
        self.setObjectName("changesPage")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 20, 28, 20)
        layout.setSpacing(12)
        self.scope_tabs = ScopeTabs(mw)
        layout.addWidget(self.scope_tabs)
        kpi_card, self.stats = kpi_strip(("Added", "Removed", "Modified", "Moved", "Renamed", "New findings", "Resolved",
                                          "Score Δ"), size=16)
        layout.addWidget(kpi_card)
        self.baseline_label = QLabel("No baseline. Each analysis is compared with the latest earlier export of the same "
                                     "source in the output folder, or choose a bundle with Compare with…")
        self.baseline_label.setObjectName("StatusLabel")
        self.baseline_label.setFont(mono_font(9))
        self.baseline_label.setWordWrap(True)
        layout.addWidget(self.baseline_label)
        toolbar = SimpleCardWidget()
        bars = QVBoxLayout(toolbar)
        bars.setContentsMargins(16, 10, 16, 10)
        bars.setSpacing(8)
        top = QHBoxLayout()
        top.setSpacing(10)
        self.segment = SegmentedWidget()
        for key, label in self.MODES:
            self.segment.addItem(key, label, lambda k=key: mw.set_changes_mode(k))
        self.segment.setCurrentItem("all")
        top.addWidget(self.segment, 1)
        compare = PushButton(FIF.FOLDER, "Compare with…")
        compare.clicked.connect(mw.compare_with_bundle)
        previous = PushButton(FIF.HISTORY, "Previous run")
        previous.clicked.connect(mw.compare_with_previous)
        clear = PushButton(FIF.CLOSE, "Clear")
        clear.clicked.connect(mw.clear_comparison)
        bottom = QHBoxLayout()
        bottom.setSpacing(10)
        self.search = SearchLineEdit()
        self.search.setPlaceholderText("Search changes…")
        self.search.setMinimumWidth(340)
        self.search.textChanged.connect(lambda _: mw.populate_changes())
        bottom.addWidget(self.search)
        bottom.addStretch(1)
        self.count_label = CaptionLabel("")
        self.count_label.setStyleSheet(f"color: {TEXT_FAINT};")
        bottom.addWidget(self.count_label)
        bottom.addWidget(compare)
        bottom.addWidget(previous)
        bottom.addWidget(clear)
        bars.addLayout(top)
        bars.addLayout(bottom)
        layout.addWidget(toolbar)
        splitter = QSplitter(Qt.Vertical)
        self.table = TableWidget()
        self.table.setColumnCount(6)
        self.table.setHorizontalHeaderLabels(["Kind", "Change", "Severity", "Scope", "Rule", "Detail"])
        style_table(self.table, [80, 100, 90, 140, 230, 480])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSortingEnabled(True)
        self.table.itemSelectionChanged.connect(mw.show_change)
        self.table.itemDoubleClicked.connect(mw.open_change_rule)
        splitter.addWidget(self.table)
        detail_card = SimpleCardWidget()
        detail_layout = QVBoxLayout(detail_card)
        detail_layout.setContentsMargins(14, 10, 14, 14)
        title = CaptionLabel("CHANGE DETAIL")
        title.setStyleSheet(f"color: {TEXT_FAINT}; letter-spacing: 1px;")
        detail_layout.addWidget(title)
        self.detail = TextBrowser()
        self.detail.setObjectName("DetailPane")
        self.detail.setFont(mono_font(9))
        self.detail.setMinimumHeight(110)
        style_scrollbars(self.detail)
        detail_layout.addWidget(self.detail)
        splitter.addWidget(detail_card)
        splitter.setSizes([460, 180])
        layout.addWidget(splitter, 1)


class RiskRegisterPage(QWidget):
    """The accepted-risk register: waivers with owner, approver, ticket, expiry and current matches."""

    COLUMNS = [("Status", 90), ("Waiver", 118), ("Target", 280), ("Owner", 120), ("Approved by", 130), ("Ticket", 120),
               ("Expires", 112), ("Days left", 80), ("Matched", 80), ("Justification", 380)]

    def __init__(self, mw: "MainWindow"):
        super().__init__(mw)
        self.mw = mw
        self.setObjectName("riskPage")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 20, 28, 20)
        layout.setSpacing(12)
        kpi_card, self.stats = kpi_strip(("Active", "Expiring ≤ 30 d", "Expired", "Revoked", "Items accepted now"), size=18)
        layout.addWidget(kpi_card)
        self.path_label = QLabel("")
        self.path_label.setObjectName("StatusLabel")
        self.path_label.setFont(mono_font(9))
        layout.addWidget(self.path_label)
        hint = CaptionLabel("Right-click a finding or hygiene item and choose Accept risk… to add a waiver. Waived items stay "
                            "in every report and are excluded from CI thresholds only; expired waivers stop applying automatically. "
                            "Revoked waivers are kept for the audit trail.")
        hint.setObjectName("PageHint")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        toolbar = SimpleCardWidget()
        bar = QHBoxLayout(toolbar)
        bar.setContentsMargins(16, 10, 16, 10)
        bar.setSpacing(8)
        for button_icon, text, slot in ((FIF.ADD, "Add Waiver…", mw.add_waiver), (FIF.EDIT, "Edit…", mw.edit_waiver),
                                        (FIF.DATE_TIME, "Renew +90 days", mw.renew_waiver),
                                        (FIF.REMOVE, "Revoke", mw.revoke_waiver), (FIF.SYNC, "Reload", mw.reload_waivers)):
            button = PrimaryPushButton(button_icon, text) if text.startswith("Add") else PushButton(button_icon, text)
            button.clicked.connect(slot)
            bar.addWidget(button)
        self.show_closed = CheckBox("Show expired and revoked")
        self.show_closed.setChecked(True)
        self.show_closed.stateChanged.connect(lambda _: mw.populate_risk_register())
        bar.addWidget(self.show_closed)
        bar.addStretch(1)
        self.count_label = CaptionLabel("")
        self.count_label.setStyleSheet(f"color: {TEXT_FAINT};")
        bar.addWidget(self.count_label)
        layout.addWidget(toolbar)
        splitter = QSplitter(Qt.Vertical)
        self.table = TableWidget()
        self.table.setColumnCount(len(self.COLUMNS))
        self.table.setHorizontalHeaderLabels([name for name, _ in self.COLUMNS])
        style_table(self.table, [width for _, width in self.COLUMNS])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setSortingEnabled(True)
        self.table.itemSelectionChanged.connect(mw.show_waiver)
        self.table.itemDoubleClicked.connect(lambda _: mw.edit_waiver())
        splitter.addWidget(self.table)
        detail_card = SimpleCardWidget()
        detail_layout = QVBoxLayout(detail_card)
        detail_layout.setContentsMargins(14, 10, 14, 14)
        title = CaptionLabel("WAIVER DETAIL")
        title.setStyleSheet(f"color: {TEXT_FAINT}; letter-spacing: 1px;")
        detail_layout.addWidget(title)
        self.detail = TextBrowser()
        self.detail.setObjectName("DetailPane")
        self.detail.setFont(mono_font(9))
        self.detail.setMinimumHeight(110)
        style_scrollbars(self.detail)
        detail_layout.addWidget(self.detail)
        splitter.addWidget(detail_card)
        splitter.setSizes([420, 200])
        layout.addWidget(splitter, 1)


# -----------------------------
# Main window
# -----------------------------
class MainWindow(FluentWindow):

    def __init__(self, load_settings=True):
        super().__init__()
        self.setWindowTitle(f"{APP_NAME} {APP_VERSION}")
        self.resize(1440, 900)
        self.setMinimumSize(1160, 780)

        app_directory = os.path.dirname(sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__))
        self.conf_path = os.path.join(app_directory, CONF_FILE)
        self.hygiene_path = os.path.join(app_directory, HYGIENE_CONF_FILE)
        self._persist = load_settings
        self.conf = read_conf(self.conf_path) if load_settings else {}
        if "api_key" in self.conf:
            self.conf.pop("api_key", None)
            write_conf(self.conf_path, self.conf)
        self._startup_notes: List[str] = []

        # Connections (keys: memory, DPAPI or PANOS_API_KEY — never plaintext on disk)
        connections_path = (os.path.join(app_directory, CONNECTIONS_FILE) if load_settings
                            else os.path.join(tempfile.gettempdir(), "panos-evaluator-unsaved-connections.json"))
        self.connections = ConnectionManager(connections_path)
        if load_settings:
            self._startup_notes += self.connections.load()
            if self.connections.import_legacy(self.conf):
                self.save_connections()
                self._startup_notes.append("Imported the previous API endpoint as connection 'Default'.")

        try:
            self.hygiene_config, notes = hygiene.load_config(self.hygiene_path if load_settings else None)
            self._startup_notes += notes
        except ValueError as exc:
            self.hygiene_config = hygiene.default_config()
            self._startup_notes.append(f"Hygiene settings ignored: {exc}")

        # Accepted-risk register (waivers.json beside the program; memory only in self-test mode)
        self.register = WaiverRegister(os.path.join(app_directory, WAIVERS_FILE) if load_settings else None)
        if load_settings:
            try:
                self.register.load()
                self._startup_notes += self.register.warnings
            except ValueError as exc:
                self._startup_notes.append(f"Risk register ignored: {exc}")
            expiring = self.register.expiring(30)
            if expiring:
                self._startup_notes.append(f"{len(expiring)} accepted-risk waiver(s) expire within 30 days: "
                                           + ", ".join(w.id for w in expiring[:5]))
            try:
                app_logging.configure(os.path.join(app_directory, LOG_FILE))
                log.info("%s %s started", APP_NAME, APP_VERSION)
            except OSError:
                pass

        saved_mode = self.conf.get("mode", "api")
        self.mode = saved_mode if saved_mode in ("api", "csv", "config") else "api"
        self.scope_mode = "single" if self.conf.get("scope_mode") == "single" else "all"
        self.include_shared = bool(self.conf.get("include_shared", True))
        self.output_dir = self.conf.get("output_dir", os.getcwd())
        self.csv_file = self.conf.get("csv_file", "")
        self.config_file = self.conf.get("config_file", "")
        self.resolve_objects = bool(self.conf.get("resolve_objects", True))
        self.compare_previous = bool(self.conf.get("compare_previous", True))

        # Runtime state
        self._busy = False
        self._cancel = threading.Event()
        self._worker: Optional[QThread] = None
        self._testing: set = set()
        self.result = None
        self.estate: Optional[EstateResult] = None
        self.scope_index = 0
        self.df_rules: Optional[pd.DataFrame] = None
        self.df_final: Optional[pd.DataFrame] = None
        self.unused: List[RuleLike] = []
        self.shadows: List[ShadowFinding] = []
        self.merges: List[Proposal] = []
        self.search_text = ""
        self.rules_search = ""

        self._filter_timer = QTimer(self)
        self._filter_timer.setSingleShot(True)
        self._filter_timer.setInterval(150)
        self._filter_timer.timeout.connect(self.apply_filters)
        self._hygiene_timer = QTimer(self)
        self._hygiene_timer.setSingleShot(True)
        self._hygiene_timer.setInterval(150)
        self._hygiene_timer.timeout.connect(self.apply_hygiene_filters)

        # Pages
        self.analyze_page = AnalyzePage(self)
        self.connections_page = ConnectionsPage(self)
        self.scopes_page = ScopesPage(self)
        self.findings_page = FindingsPage(self)
        self.hygiene_page = HygienePage(self)
        self.rules_page = RulesPage(self)
        self.merges_page = MergesPage(self)
        self.overview_page = OverviewPage(self)
        self.dashboard_page = DashboardPage(self)
        self.changes_page = ChangesPage(self)
        self.risk_page = RiskRegisterPage(self)
        self.review_page = ReviewPage(self, ScopeTabs(self), style_table, style_scrollbars)
        self.traffic_page = TrafficPage(self, ScopeTabs(self), style_table, style_scrollbars, start_task)
        self.navigationInterface.setExpandWidth(212)
        self.navigationInterface.setMinimumExpandWidth(1280)
        self.addSubInterface(self.analyze_page, FIF.HOME, "Analyze")
        self.addSubInterface(self.connections_page, icon("CONNECT", FIF.WIFI), "Connections")
        self.navigationInterface.addSeparator()
        self.addSubInterface(self.scopes_page, icon("TILES", FIF.LIBRARY), "Device Groups")
        self.addSubInterface(self.dashboard_page, icon("SPEED_HIGH", FIF.PIE_SINGLE), "Dashboard")
        self.addSubInterface(self.review_page, icon("CHECKBOX", FIF.ACCEPT), "Review Queue")
        self.addSubInterface(self.traffic_page, icon("ROUTE", FIF.PLAY), "Traffic Lab")
        self.navigationInterface.addSeparator()
        self.addSubInterface(self.findings_page, FIF.FLAG, "Findings & Evidence")
        self.addSubInterface(self.hygiene_page, icon("HEART", FIF.CERTIFICATE), "Policy Hygiene")
        self.addSubInterface(self.rules_page, FIF.LIBRARY, "Rules")
        self.addSubInterface(self.merges_page, FIF.CONSTRACT, "Merge Candidates")
        self.navigationInterface.addSeparator()
        self.addSubInterface(self.changes_page, FIF.HISTORY, "Changes")
        self.addSubInterface(self.risk_page, icon("CERTIFICATE", FIF.ACCEPT), "Risk Register")
        self.addSubInterface(self.overview_page, FIF.PIE_SINGLE, "Overview")

        geometry = str(self.conf.get("window_geometry", ""))
        match = re.match(r"^(\d{3,5})x(\d{3,5})", geometry)
        if match:
            self.resize(int(match.group(1)), int(match.group(2)))
        if self.width() >= 1280:
            self.navigationInterface.expand(useAni=False)

        self.refresh_connections()
        self.populate_hygiene()
        self.populate_dashboard()
        self.populate_changes()
        self.populate_risk_register()
        self.set_mode(self.mode, initial=True)
        self._install_shortcuts()

        if self._startup_notes:
            QTimer.singleShot(700, lambda: InfoBar.warning(
                "Startup notices", "\n".join(self._startup_notes), parent=self,
                position=InfoBarPosition.TOP_RIGHT, duration=12000))

        if self.conf:
            console(f"Configuration loaded from {self.conf_path}")
        else:
            console("No existing configuration found, using defaults")
        console("\n=== Dependency Check ===")
        for dep in check_dependencies():
            console(dep)
            log.info("Dependency: %s", dep)
        console("========================\n")

    # ----- window / configuration -----

    def set_mode(self, mode: str, initial: bool = False):
        self.mode = mode
        page = self.analyze_page
        if not initial:
            page.mode_segment.setCurrentItem(mode)
        page.mode_stack.setCurrentIndex({"api": 0, "csv": 1, "config": 2}[mode])
        page.test_button.setEnabled(mode == "api" and not self._busy)
        page.analyze_button.setText({"api": "Fetch && Analyze", "csv": "Import && Analyze", "config": "Analyze Config"}[mode])
        self._update_status_for_mode()

    def set_include_shared(self, value: bool):
        self.include_shared = bool(value)
        for check in (self.analyze_page.shared_check, self.analyze_page.config_shared_check):
            if check.isChecked() != self.include_shared:
                check.blockSignals(True)
                check.setChecked(self.include_shared)
                check.blockSignals(False)

    def _update_status_for_mode(self):
        if self.mode == "api":
            self.set_status(self._get_config_status() if self.connections.active else
                            "No device selected. The demo runs locally with a sample policy and three traffic tests.")
        elif self.mode == "config":
            self.set_status(f"Ready to analyze configuration file: {os.path.basename(self.config_file)}" if self.config_file
                            else "Ready to analyze a configuration file... | Select a firewall or Panorama XML")
        elif self.csv_file:
            self.set_status(f"Ready to analyze CSV file: {os.path.basename(self.csv_file)}")
        else:
            self.set_status("Ready to analyze CSV file... | Select CSV file")

    def set_status(self, text: str):
        self.analyze_page.set_status(text)

    def choose_output_dir(self):
        directory = QFileDialog.getExistingDirectory(self, "Output folder", self.output_dir or os.getcwd())
        if directory:
            self.output_dir = directory
            self.analyze_page.output_edit.setText(directory)

    def choose_config_file(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Select a PAN-OS configuration file",
            os.path.dirname(self.config_file) if self.config_file else os.getcwd(),
            "PAN-OS configuration (*.xml);;All files (*.*)")
        if path:
            self.config_file = path
            self.analyze_page.config_edit.setText(path)
            self._update_status_for_mode()

    def choose_csv_file(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Select CSV Export File",
            os.path.dirname(self.csv_file) if self.csv_file else os.getcwd(),
            "CSV files (*.csv);;All files (*.*)")
        if path:
            self.csv_file = path
            self.analyze_page.csv_edit.setText(path)
            self._update_status_for_mode()

    def _conf_data(self) -> Dict[str, Any]:
        return {
            "output_dir": self.output_dir,
            "csv_file": self.csv_file,
            "config_file": self.config_file,
            "resolve_objects": self.resolve_objects,
            "compare_previous": self.compare_previous,
            "mode": self.mode,
            "scope_mode": self.scope_mode,
            "include_shared": self.include_shared,
            "window_geometry": f"{self.width()}x{self.height()}",
            "last_saved": now_iso(),
        }

    def save_conf(self):
        data = self._conf_data()
        write_conf(self.conf_path, data)
        self.save_connections()
        self.conf = data
        self.set_status(f"✅ Configuration saved to {self.conf_path}")
        InfoBar.success("Configuration saved", self.conf_path, parent=self,
                        position=InfoBarPosition.TOP_RIGHT, duration=4000)

    def show_config(self):
        lines = []
        for c in self.connections.connections:
            flags = ("enabled" if c.enabled else "disabled") + (", active" if c.id == self.connections.active_id else "")
            lines.append(f"  - {c.label} [{flags}] auth={c.auth_method} key={CREDENTIAL_LABELS[self.connections.credential_source(c.id)]}")
        report = self.result.hygiene if self.result is not None else None
        text = f"""Current Configuration
====================

Analysis Mode: {dict(api='Live Device', csv='CSV Import', config='Configuration File')[self.mode]}

Connections ({len(self.connections.connections)}, {len(self.connections.enabled_connections())} enabled):
{chr(10).join(lines) or '  (none)'}
Connection file: {self.connections.path}
Key storage: {self.connections.store.description}

CSV Configuration:
CSV File: {self.csv_file or 'Not set'}

Configuration File: {self.config_file or 'Not set'}
Resolve objects: {'yes' if self.resolve_objects else 'no'}
Compare with previous run: {'yes' if self.compare_previous else 'no'}

Accepted-risk register: {self.register.path or '(memory)'}
Waivers: {', '.join(f'{v} {k}' for k, v in self.register.counts().items())}

Policy Hygiene:
Settings file: {self.hygiene_path}{'' if os.path.isfile(self.hygiene_path) else ' (defaults in use)'}
Last score: {format_score(report.scores.get('overall')) + ' (' + report.grade + ')' if report else 'not run'}

General Configuration:
Output Directory: {self.output_dir or os.getcwd()}
Window Geometry: {self.width()}x{self.height()}

Configuration File: {self.conf_path}
Last Saved: {self.conf.get('last_saved', 'Never')}

Configuration Status:
{self._get_config_status()}
"""
        DetailDialog("Current Configuration", "⚙️ Current Configuration", text, self, size=(760, 560)).exec()

    def show_dependencies(self):
        issues = check_dependencies()
        text = "Dependency Status:\n" + "=" * 50 + "\n\n"
        text += "\n".join(issues)
        text += "\n\n" + "=" * 50 + "\n\nIf any dependencies are missing, install them with:\npip install -r requirements.txt\n"
        DetailDialog("Dependency Check", "🔧 Dependency Check", text, self, size=(540, 420)).exec()

    def _get_config_status(self) -> str:
        parts = [f"Mode: {({'api': 'API Connection', 'csv': 'CSV Import', 'config': 'Configuration File'})[self.mode]}"]
        if self.mode == "config":
            parts.append(f"Config: {os.path.basename(self.config_file)}" if self.config_file else "Config: Not selected")
        elif self.mode == "api":
            active = self.connections.active
            if active:
                parts.append(f"Connection: {active.name}")
                parts.append(TRANSPORT_LABELS[active.transport])
                parts.append("All scopes" if self.scope_mode == "all" else f"Scope: {active.scope}")
            else:
                parts.append("Connection: none enabled")
        else:
            parts.append(f"CSV: {os.path.basename(self.csv_file)}" if self.csv_file else "CSV: Not selected")
        if self.output_dir and self.output_dir != os.getcwd():
            parts.append(f"Output: {os.path.basename(self.output_dir)}")
        else:
            parts.append("Output: Current directory")
        return " | ".join(parts)

    def closeEvent(self, event):
        if self._persist and not self.traffic_page.discard_changes():
            event.ignore()
            return
        if self._persist:
            try:
                write_conf(self.conf_path, self._conf_data())
                self.connections.save()
                console(f"Settings auto-saved to {self.conf_path}")
            except Exception as exc:
                console(f"Warning: Could not auto-save settings: {exc}")
        self._cancel.set()
        # Never tear down an active Qt thread, even during a large export or test suite.
        workers = [self._worker] + list(self.__dict__.get("_tasks", set()))
        for worker in workers:
            try:
                if worker is not None and worker.isRunning() and not worker.wait(1500):
                    event.ignore()
                    self.notify("info", "Finishing background work", "Close the window when the current task has finished.")
                    return
            except RuntimeError:
                pass
        log.info("Closed")
        super().closeEvent(event)

    def notify(self, kind: str, title: str, message: str, duration: int = 5000):
        getattr(InfoBar, kind)(title, message, parent=self, position=InfoBarPosition.TOP_RIGHT, duration=duration)

    # ----- connections -----

    def save_connections(self):
        if not self._persist:
            return
        try:
            self.connections.save()
        except OSError as exc:
            self.notify("error", "Could not save connections", str(exc), 8000)

    def refresh_connections(self, select_id: Optional[str] = None):
        manager = self.connections
        table = self.connections_page.table
        select_id = select_id or self.selected_connection_id()
        table.setRowCount(0)
        for connection in manager.connections:
            row = table.rowCount()
            table.insertRow(row)
            enabled = QTableWidgetItem("● ON" if connection.enabled else "○ OFF")
            enabled.setForeground(QColor(STATUS_OK if connection.enabled else TEXT_FAINT))
            enabled.setFont(mono_font(9, bold=True))
            enabled.setToolTip("Click to toggle")
            enabled.setData(Qt.UserRole, connection.id)
            table.setItem(row, 0, enabled)
            active = QTableWidgetItem("★" if connection.id == manager.active_id else "")
            active.setForeground(QColor(SIGNAL))
            table.setItem(row, 1, active)
            if connection.id in self._testing:
                last, color = "Testing…", STATUS_INFO
            elif connection.last_test_ok is None:
                last, color = "Never tested", TEXT_FAINT
            else:
                stamp = connection.last_test_at.replace("T", " ")[:16]
                last = f"{'✓' if connection.last_test_ok else '✗'} {stamp} {connection.last_test_message}"
                color = STATUS_OK if connection.last_test_ok else STATUS_FAIL
            device = connection.device_info
            device_text = " · ".join(x for x in (device.get("hostname"), device.get("model"),
                                                 f"PAN-OS {device['sw-version']}" if device.get("sw-version") else "") if x)
            api_auth = ("Username/password" + (f" ({connection.username})" if connection.username else "")
                        if connection.auth_method == "credentials" else "API key")
            auth_text = {"api": api_auth, "ssh": f"SSH ({connection.ssh_username})",
                         "auto": f"{api_auth} + SSH"}[connection.transport]
            credentials, ready = self.credential_summary(connection)
            values = [connection.name, connection.host, connection.scope, connection.rulebase,
                      TRANSPORT_LABELS[connection.transport], auth_text, credentials, last, device_text]
            for column, value in enumerate(values, 2):
                item = QTableWidgetItem(value)
                if column == 8:
                    item.setForeground(QColor(TEXT_MUTED if ready else STATUS_FAIL))
                if column == 9:
                    item.setForeground(QColor(color))
                if not connection.enabled:
                    item.setForeground(QColor(TEXT_FAINT))
                table.setItem(row, column, item)
            if connection.id == select_id:
                table.selectRow(row)
        total, enabled_count = len(manager.connections), len(manager.enabled_connections())
        self.connections_page.count_label.setText(f"{enabled_count} enabled / {total} connections")
        self._refresh_connection_combo()
        self.show_connection_detail()

    def _refresh_connection_combo(self):
        combo = self.analyze_page.connection_combo
        combo.blockSignals(True)
        combo.clear()
        self._combo_ids = []
        enabled = self.connections.enabled_connections()
        for connection in enabled:
            combo.addItem(connection.label)
            self._combo_ids.append(connection.id)
        if not enabled:
            combo.addItem("No enabled connections")
            self._combo_ids.append("")
        active = self.connections.active_id
        combo.setCurrentIndex(self._combo_ids.index(active) if active in self._combo_ids else 0)
        combo.blockSignals(False)
        self._update_connection_info()

    def _update_connection_info(self):
        active = self.connections.active
        label = self.analyze_page.connection_info
        if active is None:
            label.setText("Add a connection, choose a file above, or try the offline demo.")
            label.setStyleSheet(f"color: {STATUS_WARN};")
            return
        credentials, ready = self.credential_summary(active)
        device = active.device_info
        pieces = [f"{active.device_type} · {active.scope}/{active.rulebase}", TRANSPORT_LABELS[active.transport], credentials]
        if device:
            pieces.append(" ".join(x for x in (device.get("hostname", ""), device.get("model", ""), device.get("sw-version", "")) if x))
        if active.last_test_ok is not None:
            pieces.append(f"last test {'ok' if active.last_test_ok else 'failed'} {active.last_test_at.replace('T', ' ')[:16]}")
        label.setText(" | ".join(pieces))
        label.setStyleSheet(f"color: {TEXT_MUTED if ready else STATUS_FAIL};")

    def on_connection_selected(self, index: int):
        ids = getattr(self, "_combo_ids", [])
        if 0 <= index < len(ids) and ids[index]:
            self.connections.set_active(ids[index])
            self.save_connections()
            self.refresh_connections()
            self._update_status_for_mode()

    def selected_connection_id(self) -> Optional[str]:
        table = self.connections_page.table
        row = table.currentRow()
        if row < 0 or not table.selectedItems():
            return None
        item = table.item(row, 0)
        return item.data(Qt.UserRole) if item is not None else None

    def _require_selected(self) -> Optional[str]:
        cid = self.selected_connection_id()
        if cid is None:
            self.notify("info", "Select a connection", "Choose a row on the Connections page first.", 3000)
        return cid

    def on_connection_cell_clicked(self, row: int, column: int):
        if column == 0:
            item = self.connections_page.table.item(row, 0)
            if item is not None:
                self.toggle_connection(item.data(Qt.UserRole))

    def show_connection_detail(self):
        cid = self.selected_connection_id()
        detail = self.connections_page.detail
        if cid is None:
            detail.setHtml(f"<span style='color:{TEXT_FAINT};'>Select a connection to see its endpoint, credentials "
                           f"and last test results. Add a connection to analyze a live firewall or Panorama.</span>")
            return
        c = self.connections.get(cid)
        source = self.connections.credential_source(cid)
        try:
            endpoint = normalize_endpoint(c.host)
        except ValueError:
            endpoint = c.host
        body = "<div style='font-family:\"Cascadia Mono\",Consolas,monospace;'>"
        body += (f"<span style='color:{TEXT_PRIMARY}; font-weight:700;'>{html.escape(c.name)}</span>"
                 f"<span style='color:{TEXT_FAINT};'> · {html.escape(endpoint)} · "
                 f"{'enabled' if c.enabled else 'disabled'}{' · active' if cid == self.connections.active_id else ''}</span><br><br>")
        body += detail_block("SCOPE", f"{c.device_type} · {c.scope} / {c.rulebase}")
        body += detail_block("AUTHENTICATION", ("Username & password → generated API key" + (f" (user {c.username})" if c.username else ""))
                             if c.auth_method == "credentials" else "API key")
        body += detail_block("API KEY", f"{CREDENTIAL_LABELS[source]}{' · remember enabled' if c.remember_key else ''}")
        body += detail_block("TLS", f"verification required · CA: {c.ca_file or 'system trust store'} · timeout {c.timeout:g}s")
        body += detail_block("TRANSPORT", TRANSPORT_LABELS[c.transport])
        if c.ssh_username or c.transport != "api":
            credential = (f"private key {c.ssh_key_file}" if c.ssh_auth == "key_file"
                          else SSH_CREDENTIAL_LABELS[self.connections.ssh_credential_source(cid)])
            body += detail_block("SSH", f"{c.ssh_username or '(no username)'}@{host_label(c.host)}:{c.ssh_port} · {credential} · "
                                        f"host key {c.ssh_host_fingerprint or 'NOT TRUSTED YET'}")
        if c.last_test_ok is not None:
            body += detail_block("LAST TEST", f"{'passed' if c.last_test_ok else 'failed'} at {c.last_test_at} — {c.last_test_message}")
        if c.device_info:
            body += detail_block("DEVICE", " · ".join(f"{k}={v}" for k, v in c.device_info.items() if v))
        if c.discovered_scopes:
            body += detail_block("DISCOVERED SCOPES", ", ".join(c.discovered_scopes))
        body += f"<span style='color:{TEXT_FAINT};'>Created {html.escape(c.created_at)} · updated {html.escape(c.updated_at)} · id {html.escape(c.id)}</span></div>"
        detail.setHtml(body)

    def add_connection(self):
        dialog = ConnectionDialog(self)
        if dialog.exec():
            self.refresh_connections(dialog.saved_id)
            self.notify("success", "Connection saved", self.connections.get(dialog.saved_id).label)

    def edit_connection(self):
        cid = self._require_selected()
        if cid is None:
            return
        dialog = ConnectionDialog(self, self.connections.get(cid))
        if dialog.exec():
            self.refresh_connections(dialog.saved_id)
            self.notify("success", "Connection updated", self.connections.get(dialog.saved_id).label)

    def delete_connection(self):
        cid = self._require_selected()
        if cid is None:
            return
        connection = self.connections.get(cid)
        box = MessageBox("Delete connection", f"Delete '{connection.name}' and any saved key for it?", self)
        box.yesButton.setText("Delete")
        if box.exec():
            self.connections.remove(cid)
            self.save_connections()
            self.refresh_connections()

    def toggle_connection(self, cid: Optional[str] = None):
        cid = cid if isinstance(cid, str) else self._require_selected()
        if not cid:
            return
        connection = self.connections.get(cid)
        self.connections.set_enabled(cid, not connection.enabled)
        self.save_connections()
        self.refresh_connections(cid)
        self._update_status_for_mode()
        self.notify("info", f"{connection.name} {'enabled' if connection.enabled else 'disabled'}",
                    f"{len(self.connections.enabled_connections())} connections enabled", 2500)

    def set_active_connection(self):
        cid = self._require_selected()
        if cid is None:
            return
        try:
            self.connections.set_active(cid)
        except ValueError as exc:
            self.notify("warning", "Connection disabled", str(exc), 4000)
            return
        self.save_connections()
        self.refresh_connections(cid)
        self._update_status_for_mode()

    def prompt_key_for(self, cid: Optional[str]) -> bool:
        if not cid:
            self.notify("info", "No connection", "Add or enable a connection first.", 3000)
            return False
        accepted = bool(KeyPromptDialog(self, self.connections.get(cid)).exec())
        self.refresh_connections(cid)
        return accepted

    def prompt_credentials_for(self, cid: Optional[str]) -> bool:
        """Credentials for the connection's transport: API key, or SSH password plus host-key trust."""
        if not cid:
            self.notify("info", "No connection", "Add or enable a connection first.", 3000)
            return False
        c = self.connections.get(cid)
        if c.transport != "ssh":
            return self.prompt_key_for(cid)
        if not c.ssh_username or c.ssh_auth == "password":
            if not self.prompt_ssh_password(cid):
                return False
        return bool(c.ssh_host_fingerprint) or self.trust_host_key(cid)

    def key_for_selected(self):
        cid = self._require_selected()
        if cid and self.prompt_credentials_for(cid):
            self.notify("success", "Credentials ready", self.credential_summary(self.connections.get(cid))[0], 4000)

    def forget_selected_key(self):
        cid = self._require_selected()
        if cid is None:
            return
        self.connections.forget_credentials(cid)
        self.save_connections()
        self.refresh_connections(cid)
        self.notify("info", "Credentials forgotten",
                    "Session and saved API key and SSH password removed. The trusted host key is kept.", 4000)

    def credential_summary(self, c: Connection):
        """(text, ready) describing the credentials the connection's transport needs."""
        manager = self.connections
        api_source = manager.credential_source(c.id)
        api = f"API key: {CREDENTIAL_LABELS[api_source]}"
        ssh_source = manager.ssh_credential_source(c.id)
        if c.ssh_username:
            ssh = (f"SSH: {SSH_CREDENTIAL_LABELS[ssh_source]} · "
                   + ("host key trusted" if c.ssh_host_fingerprint else "host key NOT trusted"))
        else:
            ssh = "SSH: not configured"
        ssh_ready = bool(c.ssh_username) and ssh_source != "missing" and bool(c.ssh_host_fingerprint)
        if c.transport == "api":
            return api, api_source != "missing"
        if c.transport == "ssh":
            return ssh, ssh_ready
        return f"{api} | {ssh}", api_source != "missing" or ssh_ready

    def _secrets_for(self, cid: str) -> List[str]:
        return [s for s in (self.connections.get_key(cid), self.connections.get_ssh_password(cid)) if s]

    def run_blocking(self, fn, secrets: Optional[List[str]] = None) -> Dict[str, Any]:
        """Run network work off the UI thread while keeping the window responsive, then return its outcome."""
        from PySide6.QtCore import QEventLoop
        loop = QEventLoop(self)
        outcome: Dict[str, Any] = {}

        def ok(value):
            outcome["value"] = value
            loop.quit()

        def fail(message):
            outcome["error"] = message
            loop.quit()
        start_task(self, fn, ok, fail, secrets)
        loop.exec()
        return outcome

    def trust_host_key(self, cid: str) -> bool:
        c = self.connections.get(cid)
        self.set_status(f"Reading the SSH host key from {host_label(c.host)}:{c.ssh_port} (no login is attempted)…")
        outcome = self.run_blocking(lambda: fetch_host_key(c.host, c.ssh_port, min(c.timeout, 30)))
        if "error" in outcome:
            self.notify("error", "SSH host key unavailable", outcome["error"], 8000)
            return False
        fingerprint, key_type = outcome["value"]
        if fingerprint == c.ssh_host_fingerprint:
            self.notify("info", "Host key already trusted", fingerprint, 4000)
            return True
        if not confirm_host_key(self, host_label(c.host), c.ssh_port, fingerprint, key_type, c.ssh_host_fingerprint):
            return False
        self.connections.pin_host_key(cid, fingerprint)
        self.save_connections()
        self.refresh_connections(cid)
        self.notify("success", "SSH host key trusted", f"{c.name}: {fingerprint}", 5000)
        return True

    def prompt_ssh_password(self, cid: str) -> bool:
        accepted = bool(SSHPasswordDialog(self, self.connections.get(cid)).exec())
        self.refresh_connections(cid)
        return accepted

    def trust_selected_host_key(self):
        cid = self._require_selected()
        if cid:
            self.trust_host_key(cid)

    def ssh_password_for_selected(self):
        cid = self._require_selected()
        if cid and self.prompt_ssh_password(cid):
            self.notify("success", "SSH password ready",
                        SSH_CREDENTIAL_LABELS[self.connections.ssh_credential_source(cid)], 3000)

    def _prepare_transport(self, cid: str, prompt: bool = True) -> bool:
        """Make sure the credentials for the transport that will actually be used are present."""
        c = self.connections.get(cid)
        has_key = bool(self.connections.get_key(cid))
        if c.transport == "api" or (c.transport == "auto" and has_key):
            return has_key or (prompt and self.prompt_key_for(cid))
        if not c.ssh_username:
            if c.transport == "auto":
                return prompt and self.prompt_key_for(cid)
            if prompt:
                self.show_error(f"Set an SSH username for '{c.name}' (Edit connection → SSH CLI).")
            return False
        if c.ssh_auth == "key_file":
            if not c.ssh_key_file:
                if prompt:
                    self.show_error(f"Choose an SSH private key file for '{c.name}'.")
                return False
        elif not self.connections.get_ssh_password(cid):
            if not (prompt and self.prompt_ssh_password(cid)):
                return False
        if not c.ssh_host_fingerprint:
            return prompt and self.trust_host_key(cid)
        return True

    def test_selected_connection(self):
        cid = self._require_selected()
        if cid:
            self.test_connection(cid)

    def test_api_connection(self):
        active = self.connections.active
        if active is None:
            self.show_error("Add or enable an API connection on the Connections page.")
            return
        self.test_connection(active.id)

    def test_connection(self, cid: str, prompt: bool = True):
        if cid in self._testing:
            return
        connection = self.connections.get(cid)
        if not self._prepare_transport(cid, prompt):
            if not prompt:
                self.connections.record_test(cid, False, "Not ready — " + self.credential_summary(connection)[0])
            self.refresh_connections()
            return
        try:
            reader = self.connections.open_reader(cid)
        except ValueError as exc:
            self.connections.record_test(cid, False, str(exc))
            self.refresh_connections()
            return
        self._testing.add(cid)
        self.refresh_connections()

        def job():
            try:
                outcome = reader.test_connection()
                outcome["transport"] = getattr(reader, "transport", "api")
                return outcome
            finally:
                reader.close()

        def ok(outcome):
            self._testing.discard(cid)
            device = outcome["device"]
            message = f"{outcome['rule_count']} rules · {outcome['latency_ms']} ms · {outcome['transport'].upper()}"
            self.connections.record_test(cid, True, message, device)
            self.save_connections()
            self.refresh_connections()
            text = (f"{device.get('hostname', '')} {device.get('model', '')} PAN-OS {device.get('sw-version', '?')} · {message}"
                    + (("\n" + " ".join(outcome["notes"])) if outcome["notes"] else ""))
            self.notify("warning" if outcome["notes"] else "success", f"{connection.name}: connection verified", text, 7000)

        def fail(message):
            self._testing.discard(cid)
            self.connections.record_test(cid, False, message)
            self.save_connections()
            self.refresh_connections()
            self.notify("error", f"{connection.name}: test failed", message, 9000)
        start_task(self, job, ok, fail, self._secrets_for(cid))

    def test_all_enabled(self):
        enabled = self.connections.enabled_connections()
        if not enabled:
            self.notify("info", "Nothing to test", "No connections are enabled.", 3000)
            return
        for connection in enabled:
            self.test_connection(connection.id, prompt=False)

    # ----- analysis lifecycle -----

    def run_analyze(self):
        if self._busy:
            return
        try:
            if self.mode == "api":
                active = self.connections.active
                if active is None:
                    raise ValueError("Add or enable a connection on the Connections page.")
                if not self._prepare_transport(active.id):
                    return
                self._cancel.clear()
                reader = self.connections.open_reader(active.id, cancel=self._cancel)
                all_scopes = self.scope_mode == "all"
                worker = EstateWorker(reader, active.host, None if all_scopes else [active.scope],
                                      all_scopes and self.include_shared, self._cancel, self._secrets_for(active.id),
                                      self.hygiene_config, self.output_dir or os.getcwd(), self,
                                      objects=self.resolve_objects, compare_previous=self.compare_previous)
                status = (f"Connecting to {active.name} over {TRANSPORT_LABELS[active.transport]} · "
                          + ("every device group / VSYS" if all_scopes else f"scope {active.scope}") + "…")
                for secret in self._secrets_for(active.id):
                    app_logging.register_secret(secret)
                log.info("Live analysis started: %s (%s)", active.name, active.transport)
            elif self.mode == "config":
                if not os.path.isfile(self.config_file):
                    raise ValueError("Select an existing PAN-OS configuration file (XML).")
                self._cancel.clear()
                path, cancel = self.config_file, self._cancel
                worker = EstateWorker(lambda: ConfigXMLReader(path, cancel), "", None, self.include_shared, self._cancel, [],
                                      self.hygiene_config, self.output_dir or os.getcwd(), self,
                                      objects=self.resolve_objects, compare_previous=self.compare_previous)
                status = f"Reading configuration file {os.path.basename(path)}…"
                log.info("Configuration file analysis started: %s", path)
            else:
                if not os.path.isfile(self.csv_file):
                    raise ValueError("Select an existing CSV policy export.")
                self._cancel.clear()
                worker = AnalysisWorker(CSVReader(self.csv_file), "CSV: " + os.path.basename(self.csv_file), self._cancel,
                                        None, self.hygiene_config, self.output_dir or os.getcwd(), self,
                                        compare_previous=self.compare_previous)
                status = "Validating CSV…"
                log.info("CSV analysis started: %s", self.csv_file)
        except (ValueError, OSError) as exc:
            self.show_error(str(exc))
            return

        self._set_busy(True)
        self.set_status(status)
        worker.progressed.connect(self.set_status)
        worker.result_ready.connect(self._on_result)
        worker.failed.connect(self._on_failed)
        worker.cancelled.connect(self._on_cancelled)
        self._worker = worker
        worker.start()

    def _set_busy(self, busy: bool):
        self._busy = busy
        page = self.analyze_page
        page.analyze_button.setEnabled(not busy)
        page.export_button.setEnabled(not busy and self.result is not None)
        page.test_button.setEnabled(not busy and self.mode == "api")
        page.cancel_button.setEnabled(busy)
        page.progress.setVisible(busy)
        if busy:
            page.progress.start()
        else:
            page.progress.stop()

    def cancel_analysis(self):
        self._cancel.set()
        self.set_status("Cancelling… an active HTTPS request may take up to its configured timeout.")

    def _on_result(self, payload):
        self._set_busy(False)
        if self._cancel.is_set():
            self.set_status("Analysis cancelled. Previous results retained.")
            return
        if isinstance(payload, EstateResult):
            estate = payload
        else:
            estate = EstateResult(os.path.basename(self.csv_file) or "CSV import", {}, "csv",
                                  [ScopeResult("CSV import", [], payload)])
            estate.provenance = payload.provenance
        self._apply_waivers(estate)
        self._apply_estate(estate)
        log.info("Analysis complete: %s, %s/%s scopes", estate.host, len(estate.successful), len(estate.scopes))
        if estate.transport == "csv":
            report = payload.hygiene
            score = f" · hygiene {format_score(report.scores.get('overall'))} ({report.grade})" if report else ""
            self.notify("success", "Analysis complete",
                        f"{len(payload.findings)} findings · {len(payload.merges)} merge candidates{score}")
            return
        failed = len(estate.scopes) - len(estate.successful)
        findings = sum(len(s.result.findings) for s in estate.successful)
        self.notify("warning" if failed else "success",
                    f"{estate.host}: {len(estate.successful)}/{len(estate.scopes)} scopes evaluated",
                    f"{findings} findings across scopes · {estate.transport.upper()}"
                    + (f" · {failed} scope(s) could not be read" if failed else ""), 8000)

    def _apply_waivers(self, estate: EstateResult):
        try:
            apply_estate_waivers(estate, self.register, self.hygiene_config)
        except Exception as exc:
            self.notify("warning", "Risk register not applied", str(exc), 6000)

    def _on_failed(self, message: str):
        log.error("Operation failed: %s", message)
        self._set_busy(False)
        self.set_status("Operation failed. Previous results retained.")
        self.notify("error", "Operation failed", message, 8000)

    def _on_cancelled(self, message: str):
        self._set_busy(False)
        self.set_status(message)

    def show_error(self, message: str):
        box = MessageBox(APP_NAME, message, self)
        box.yesButton.setText("OK")
        box.cancelButton.hide()
        box.exec()

    # ----- results -----

    def _apply_result(self, result, switch: bool = True):
        self.result = result
        self.traffic_page.set_result(result)
        self.analyze_page.kpi_card.show()
        self.analyze_page.export_button.setEnabled(not self._busy)
        self.df_rules = pd.DataFrame([r.to_row() for r in result.rules])
        self.shadows, self.merges = result.shadows, result.merges

        merge_table = self.merges_page.table
        merge_table.setSortingEnabled(False)
        merge_table.setRowCount(0)
        for index, proposal in enumerate(result.merges):
            merge_table.insertRow(index)
            merge_table.setItem(index, 0, QTableWidgetItem(proposal.scope))
            merge_table.setItem(index, 1, QTableWidgetItem(", ".join(proposal.source_rules)))
            merge_table.setItem(index, 2, QTableWidgetItem(proposal.confidence))
            merge_table.setItem(index, 3, QTableWidgetItem(
                proposal.order_reason or "No potentially overlapping intervening rules in the supplied scope"))
            merge_table.item(index, 0).setData(Qt.UserRole, index)
        merge_table.setSortingEnabled(True)

        self.unused = [r for r in result.rules if not r.disabled and r.hits_total == 0]
        self.df_final = self.df_rules.copy()
        recs: Dict[Any, List[str]] = {}
        for f in result.findings:
            recs.setdefault((f.scope, f.position), []).append(f"{f.category}: {f.recommendation}")
        if not self.df_final.empty:
            self.df_final["Recommendation"] = [
                " | ".join(recs.get((f"{r.scope}/{r.location or 'local'}", r.position), []))
                for r in result.rules
            ]
        else:
            self.df_final = pd.DataFrame(columns=HEADER_ORDER)

        self.apply_filters()
        self.populate_overview(result.rules, result.shadows, result.merges, result.metadata["source"])
        self._overview_result_rows(result)
        self.populate_hygiene()
        self._update_kpis(result)
        self.populate_dashboard()
        self.populate_changes()

        self.set_status(
            f"Analysis complete · {len(result.warnings)} data quality notices · "
            f"Selected scope only; review Overview for limitations.")
        if switch:
            self.switchTo(self.findings_page)

    # ----- scopes (device groups / VSYS) -----

    def _scope_pages(self):
        return (self.dashboard_page, self.review_page, self.traffic_page,
                self.findings_page, self.hygiene_page, self.rules_page, self.merges_page,
                self.changes_page, self.overview_page)

    def _clear_results(self):
        self.result = None
        self.analyze_page.kpi_card.hide()
        self.analyze_page.export_button.setEnabled(False)
        self.traffic_page.set_result(None)
        self.df_rules = self.df_final = None
        for table in (self.findings_page.table, self.rules_page.table, self.merges_page.table, self.overview_page.table):
            table.setRowCount(0)
        self.findings_page.count_label.setText("")
        self.populate_hygiene()
        self.populate_dashboard()
        self.populate_changes()
        for block in self.analyze_page.stats.values():
            block.set_value("—")

    def _apply_estate(self, estate: EstateResult):
        self.estate = estate
        first = next((i for i, s in enumerate(estate.scopes) if s.ok), None)
        for page in self._scope_pages():
            page.scope_tabs.populate(estate.scopes, first or 0)
        self.populate_scopes_page()
        if first is None:
            self._clear_results()
            self.set_status("No scope could be read; see Device Groups for the errors.")
            self.switchTo(self.scopes_page)
            return
        self.scope_index = first
        self._apply_result(estate.scopes[first].result, switch=False)
        if estate.transport != "csv":
            self.set_status(f"{estate.host}: {len(estate.successful)}/{len(estate.scopes)} scopes evaluated · "
                            f"{TRANSPORT_NAMES.get(estate.transport, estate.transport)} · use the scope tabs to switch.")
        self.populate_risk_register()
        self.switchTo(self.scopes_page if len(estate.scopes) > 1 else self.dashboard_page)

    def select_scope(self, index: int):
        estate = self.estate
        if estate is None or not 0 <= index < len(estate.scopes):
            return
        scope = estate.scopes[index]
        if not scope.ok:
            self.notify("error", f"{scope.scope} could not be read", scope.error, 8000)
            for page in self._scope_pages():
                page.scope_tabs.select(self.scope_index)
            return
        self.scope_index = index
        for page in self._scope_pages():
            page.scope_tabs.select(index)
        self._apply_result(scope.result, switch=False)
        self.set_status(f"Viewing scope {scope.scope} ({index + 1}/{len(estate.scopes)}) · {'+'.join(scope.rulebases) or 'import'}")

    def open_scope_row(self, item=None):
        if item is None or self.estate is None:
            return
        first = self.scopes_page.table.item(item.row(), 0)
        index = first.data(Qt.UserRole) if first is not None else None
        if index is None:
            return
        if self.estate.scopes[index].ok:
            self.select_scope(index)
            self.switchTo(self.findings_page)
        else:
            self.select_scope(index)

    def populate_scopes_page(self):
        page, estate = self.scopes_page, self.estate
        table = page.table
        table.setSortingEnabled(False)
        table.setRowCount(0)
        if estate is None:
            for block in page.stats.values():
                block.set_value("—")
            return
        ok = estate.successful
        failed = len(estate.scopes) - len(ok)
        scores = [s.result.metadata.get("hygiene_score") for s in ok if s.result.metadata.get("hygiene_score") is not None]
        lowest = min(scores) if scores else None
        page.stats["Scopes"].set_value(str(len(estate.scopes)))
        page.stats["Evaluated"].set_value(str(len(ok)))
        page.stats["Failed"].set_value(str(failed), STATUS_FAIL if failed else None)
        page.stats["Rules"].set_value(str(sum(len(s.result.rules) for s in ok)))
        page.stats["Findings"].set_value(str(sum(len(s.result.findings) for s in ok)))
        page.stats["Lowest hygiene"].set_value(format_score(lowest), score_color(lowest))
        device = estate.device or {}
        transport = {"api": "XML API", "ssh": "SSH CLI", "csv": "CSV import"}.get(estate.transport, estate.transport)
        details = [estate.host, device.get("model", ""), f"PAN-OS {device['sw-version']}" if device.get("sw-version") else "",
                   device.get("device_type", ""), transport, estate.generated_at.replace("T", " ")[:19] + " UTC"]
        page.device_label.setText(" · ".join(x for x in details if x))
        for index, scope in enumerate(estate.scopes):
            row = table.rowCount()
            table.insertRow(row)
            summary = scope.summary()
            name = QTableWidgetItem(scope.scope)
            name.setData(Qt.UserRole, index)
            table.setItem(row, 0, name)
            table.setItem(row, 1, QTableWidgetItem(summary["rulebases"] or "—"))
            status = QTableWidgetItem("OK" if scope.ok else "FAILED")
            status.setForeground(QColor(STATUS_OK if scope.ok else STATUS_FAIL))
            status.setFont(mono_font(9, bold=True))
            table.setItem(row, 2, status)
            if scope.ok:
                score = summary["hygiene_score"]
                changes = (summary.get("changes") or {}).get("total_rule_changes")
                values = [SortItem(str(summary["rule_count"]), summary["rule_count"]),
                          SortItem(str(summary["finding_count"]), summary["finding_count"]),
                          SortItem(str(summary["high"]), summary["high"]),
                          SortItem(f"{format_score(score)} {summary['hygiene_grade'] or ''}".strip(), -1 if score is None else score),
                          SortItem(str(summary["merge_candidates"]), summary["merge_candidates"]),
                          SortItem(str(summary.get("waived", 0)), summary.get("waived", 0)),
                          SortItem("—" if changes is None else str(changes), -1 if changes is None else changes),
                          QTableWidgetItem(f"{len(scope.result.warnings)} data notices")]
                if summary["high"]:
                    values[2].setForeground(QColor(STATUS_FAIL))
                values[3].setForeground(QColor(score_color(score)))
                if summary.get("waived"):
                    values[5].setForeground(QColor(STATUS_OK))
                if changes:
                    values[6].setForeground(QColor(STATUS_WARN))
            else:
                values = [SortItem("—", -1) for _ in range(7)] + [QTableWidgetItem(scope.error)]
                values[-1].setForeground(QColor(STATUS_FAIL))
            for column, item in enumerate(values, 3):
                table.setItem(row, column, item)
        table.setSortingEnabled(True)

    def _update_kpis(self, result):
        high = sum(f.severity == "High" for f in result.findings)
        stats = self.analyze_page.stats
        stats["Rules"].set_value(str(len(result.rules)))
        stats["High severity"].set_value(str(high), STATUS_FAIL if high else None)
        stats["Findings"].set_value(str(len(result.findings)))
        stats["Merge candidates"].set_value(str(len(result.merges)))
        stats["Counters known"].set_value(
            f"{result.metadata['known_counters']}/{len(result.rules)}",
            STATUS_WARN if result.metadata["known_counters"] < len(result.rules) else None)
        report = result.hygiene
        if report is None:
            stats["Hygiene score"].set_value("—")
        else:
            score = report.scores.get("overall")
            stats["Hygiene score"].set_value(f"{format_score(score)} {report.grade}", score_color(score))

    def _overview_result_rows(self, result):
        for metric, value, explanation in (
            ("Counter coverage", f"{result.metadata['known_counters']}/{len(result.rules)}",
             "Known counters; missing counters are never treated as zero"),
            ("Snapshot SHA-256", result.metadata["snapshot_sha256"], "Fingerprint of normalized rules and counters"),
            ("Scope limitation", "Selected rulebase", result.metadata["scope_note"]),
        ):
            self._overview_row("Evidence", metric, value, explanation)
        report = result.hygiene
        if report is not None:
            self._overview_row("Hygiene", "Health score", f"{format_score(report.scores.get('overall'))} ({report.grade})",
                               "Weighted score across available hygiene dimensions; a review priority, not certification")
            for name, value in report.scores.items():
                if name != "overall":
                    self._overview_row("Hygiene", f"{name.title()} score", format_score(value),
                                       "N/A means the dimension could not be rated from the supplied data")
            for name, count in report.counts.items():
                self._overview_row("Hygiene", f"{name.title()} items", str(count), "Hygiene review items")
            coverage = report.usage_coverage
            self._overview_row("Hygiene", "Usage coverage",
                               f"{coverage['known']} known · {coverage['unknown']} unknown · {coverage['protected']} protected · {coverage['recent']} recent",
                               "Enabled rules evaluated by usage hygiene")
            if report.trend:
                self._overview_row("Hygiene", "Trend", f"{report.trend['direction']} ({report.trend['overall_delta']})",
                                   f"Compared with {report.trend['previous_run']}")
        resolution = result.metadata.get("object_resolution") or {}
        self._overview_row("Evidence", "Object resolution", resolution.get("mode", "literal"), resolution.get("detail", ""))
        if resolution.get("mode") == "objects":
            self._overview_row("Evidence", "Values resolved", f"{resolution.get('resolved', 0)}/{resolution.get('references', 0)}",
                               "Unresolved: " + (", ".join(resolution.get("unresolved_examples", [])) or "none"))
        provenance = result.provenance or {}
        if provenance:
            self._overview_row("Evidence", "Collected by", f"{provenance.get('operator')} @ {provenance.get('workstation')}",
                               f"{provenance.get('tool')} {provenance.get('tool_version')} · {provenance.get('operations')} "
                               f"read-only operations ({provenance.get('operations_failed')} failed)")
            evidence = provenance.get("evidence") or {}
            if evidence:
                self._overview_row("Evidence", "Evidence file", evidence.get("file", ""), f"SHA-256 {evidence.get('sha256', '')}")
        if result.waivers:
            self._overview_row("Risk", "Accepted items", str(result.waivers.get("waived_findings", 0) + result.waivers.get("waived_hygiene", 0)),
                               "Waived findings and hygiene items (excluded from CI thresholds only)")
            if result.metadata.get("hygiene_score_adjusted") is not None:
                self._overview_row("Risk", "Risk-adjusted score", format_score(result.metadata["hygiene_score_adjusted"]),
                                   "Hygiene score without accepted items")
        if result.changes:
            summary = result.changes["summary"]
            self._overview_row("Drift", "Rule changes", str(summary["total_rule_changes"]),
                               f"vs baseline {result.changes['baseline']['generated_at']}")
            self._overview_row("Drift", "Findings new / resolved", f"{summary['findings_new']} / {summary['findings_resolved']}",
                               "Matched by stable finding id")
        for warning in result.warnings:
            self._overview_row("Data quality", "Warning", "Review", warning)

    def on_filter_changed(self, *_):
        self.search_text = self.findings_page.search.text()
        self._filter_timer.start()

    def on_rules_search_changed(self, text: str):
        self.rules_search = text
        self._filter_timer.start()

    def apply_filters(self):
        if self.result is None:
            return
        self.search_text = self.findings_page.search.text()
        query = self.search_text.casefold()
        severity = self.findings_page.severity_combo.currentText()

        hide = self.findings_page.hide_waived.isChecked()
        rows = [(index, f) for index, f in enumerate(self.result.findings)
                if (severity == "All severities" or f.severity == severity) and not (hide and f.waiver)
                and (not query or query in " ".join(map(str, asdict(f).values())).casefold())]
        table = self.findings_page.table
        table.setUpdatesEnabled(False)
        table.setSortingEnabled(False)
        table.setRowCount(len(rows))
        for row, (index, f) in enumerate(rows):
            table.setItem(row, 0, severity_item(f.severity))
            table.setItem(row, 1, status_item(f.waiver))
            table.setItem(row, 2, QTableWidgetItem(f.category))
            table.setItem(row, 3, QTableWidgetItem(f.scope))
            table.setItem(row, 4, SortItem(str(f.position), int(f.position)))
            table.setItem(row, 5, QTableWidgetItem(f.rule))
            table.setItem(row, 6, QTableWidgetItem(f.evidence))
            table.item(row, 0).setData(Qt.UserRole, index)
        table.setSortingEnabled(True)
        table.sortItems(0, Qt.AscendingOrder)
        table.setUpdatesEnabled(True)
        waived = sum(1 for f in self.result.findings if f.waiver)
        self.findings_page.count_label.setText(f"{len(rows)} / {len(self.result.findings)} findings"
                                               + (f" · {waived} accepted" if waived else ""))

        frame = self.df_final
        if frame is not None and not frame.empty:
            for text in (query, self.rules_search.casefold()):
                if text:
                    mask = frame.astype(str).apply(
                        lambda column: column.str.casefold().str.contains(text, regex=False)).any(axis=1)
                    frame = frame.loc[mask]
        self.populate_rules(frame)

    def populate_rules(self, df: Optional[pd.DataFrame]):
        table = self.rules_page.table
        table.setSortingEnabled(False)
        table.setRowCount(0)
        if df is None or df.empty:
            table.setSortingEnabled(True)
            return
        getters = [
            lambda r: r.get("Position"),
            lambda r: truncate(r.get("Name")),
            lambda r: truncate(r.get("Tags")),
            lambda r: r.get("Type"),
            lambda r: truncate(r.get("Source Zone")),
            lambda r: truncate(r.get("Source Address")),
            lambda r: truncate(r.get("Source User")),
            lambda r: truncate(r.get("Source Device")),
            lambda r: truncate(r.get("Destination Zone")),
            lambda r: truncate(r.get("Destination Address")),
            lambda r: truncate(r.get("Destination Device")),
            lambda r: truncate(r.get("Application")),
            lambda r: truncate(r.get("Service")),
            lambda r: self._action_display(r.get("Action", "")),
            lambda r: truncate(r.get("Profile")),
            lambda r: truncate(r.get("Options")),
            lambda r: self._hits_display(r),
            lambda r: truncate(r.get("Rule Usage Last Hit")),
            lambda r: truncate(r.get("Rule Usage First Hit")),
            lambda r: truncate(r.get("Rule Usage Apps Seen")),
            lambda r: truncate(r.get("Days With No New Apps")),
            lambda r: truncate(r.get("Modified")),
            lambda r: truncate(r.get("Created")),
            lambda r: truncate(r.get("Recommendation"), 100),
        ]
        records = df.to_dict("records")
        table.setUpdatesEnabled(False)
        table.setRowCount(len(records))
        for row, row_data in enumerate(records):
            for column, get in enumerate(getters):
                value = get(row_data)
                text = "" if value is None else str(value)
                if column == 0:
                    item = SortItem(text, int(value) if isinstance(value, (int, float)) and not pd.isna(value) else 0)
                elif column == 16:
                    hits = row_data.get("Rule Usage Hit Count")
                    item = SortItem(text, -1 if hits is None or pd.isna(hits) else int(hits))
                else:
                    item = QTableWidgetItem(text)
                if column == 13:
                    action = str(row_data.get("Action", "")).lower()
                    if action == "deny":
                        item.setForeground(QColor(STATUS_FAIL))
                    elif action == "allow":
                        item.setForeground(QColor(STATUS_OK))
                table.setItem(row, column, item)
            table.item(row, 0).setData(Qt.UserRole, row_data)
        table.setUpdatesEnabled(True)
        table.setSortingEnabled(True)

    @staticmethod
    def _hits_display(row) -> str:
        hits = row.get("Rule Usage Hit Count", row.get("Hits"))
        try:
            hits = None if pd.isna(hits) else hits
        except (TypeError, ValueError):
            hits = None
        if hits is None:
            return "N/A"
        return "0 ⚠️" if hits == 0 else str(hits)

    @staticmethod
    def _action_display(action: Any) -> str:
        action = str(action or "")
        if action.lower() == "deny":
            return f"❌ {action}"
        if action.lower() == "allow":
            return f"✅ {action}"
        return action

    def show_finding(self):
        table = self.findings_page.table
        items = table.selectedItems()
        if not items or self.result is None:
            return
        index = table.item(items[0].row(), 0).data(Qt.UserRole)
        if index is None:
            return
        f = self.result.findings[index]
        color = SEVERITY_COLORS.get(f.severity, TEXT_MUTED)
        body = (
            f"<div style='font-family:\"Cascadia Mono\",Consolas,monospace;'>"
            f"<span style='color:{color}; font-weight:700;'>{html.escape(f.severity.upper())}</span>"
            f"<span style='color:{TEXT_FAINT};'> · </span>"
            f"<span style='color:{TEXT_PRIMARY};'>{html.escape(f.category)}</span>"
            f"<span style='color:{TEXT_FAINT};'> · {html.escape(f.rule)} (position {f.position})</span><br>"
            f"<span style='color:{TEXT_FAINT};'>Scope: {html.escape(f.scope)}"
            f"    Confidence: {html.escape(str(f.confidence))}    Finding ID: {html.escape(str(f.id))}</span><br><br>"
            + detail_block("EVIDENCE", f.evidence) + detail_block("RECOMMENDED REVIEW", f.recommendation)
            + self._waiver_html(f.waiver) + "</div>")
        self.findings_page.detail.setHtml(body)

    # ----- hygiene -----

    def set_hygiene_mode(self, mode: str):
        page = self.hygiene_page
        page.mode = mode
        page.segment.setCurrentItem(mode)
        page.stack.setCurrentIndex({"tags": 1, "density": 2}.get(mode, 0))
        page.severity_combo.setEnabled(mode not in {"tags", "density"})
        page.detail.setHtml(f"<span style='color:{TEXT_FAINT};'>"
                            + ("Select a tag to see the rules that use it." if mode == "tags" else
                               "Scores, density metrics, top issues and data notices." if mode == "density" else
                               "Select an item to inspect its evidence and recommended review.") + "</span>")
        self.apply_hygiene_filters()

    def populate_hygiene(self):
        page = self.hygiene_page
        report = self.result.hygiene if self.result is not None else None
        names = {"Health": "overall", "Security": "security", "Usage": "usage", "Lint": "lint",
                 "Lifecycle": "lifecycle", "Compliance": "compliance", "Shadow": "shadow"}
        for label, key in names.items():
            if report is None:
                page.stats[label].set_value("—")
            else:
                score = report.scores.get(key)
                text = f"{format_score(score)} {report.grade}" if key == "overall" else format_score(score)
                page.stats[label].set_value(text, score_color(score))
        if report is None:
            page.trend_label.setText("Run an analysis to score policy hygiene. Thresholds are configurable under Settings.")
            page.detail.setHtml(f"<span style='color:{TEXT_FAINT};'>Hygiene review items appear here after analysis.</span>")
        else:
            counts = report.severity_breakdown
            parts = [f"{counts[s]} {s.lower()}" for s in hygiene.SEVERITY_ORDER if counts[s]]
            trend = ""
            if report.trend:
                delta = report.trend["overall_delta"]
                arrow = "▲" if report.trend["direction"] == "improving" else "▼" if report.trend["direction"] == "degrading" else "■"
                trend = f"   {arrow} {report.trend['direction']} {'' if delta is None else f'{delta:+.1f}'} vs {report.trend['previous_run'][:16]}"
            page.trend_label.setText(f"{report.counts['total']} review items · " + ", ".join(parts) + trend)
            page.detail.setHtml(f"<span style='color:{TEXT_FAINT};'>Select an item to inspect its evidence and "
                                f"recommended review.</span>")
            try:
                for key, label in HygienePage.MODES:
                    if key in report.counts:
                        page.segment.items[key].setText(f"{label} ({report.counts[key]})")
                    elif key == "tags":
                        page.segment.items[key].setText(f"{label} ({len(report.tags)})")
            except (AttributeError, KeyError):
                pass
        self.apply_hygiene_filters()

    def apply_hygiene_filters(self):
        page = self.hygiene_page
        report = self.result.hygiene if self.result is not None else None
        query = page.search.text().casefold()
        severity = page.severity_combo.currentText()
        if page.mode == "tags":
            table = page.tags_table
            table.setSortingEnabled(False)
            table.setRowCount(0)
            tags = report.tags if report else []
            shown = 0
            for index, tag in enumerate(tags):
                if query and query not in " ".join(map(str, asdict(tag).values())).casefold():
                    continue
                row = table.rowCount()
                table.insertRow(row)
                values = [tag.tag, tag.classification, SortItem(str(tag.frequency), tag.frequency),
                          SortItem(str(tag.enabled_rules), tag.enabled_rules), SortItem(str(tag.disabled_rules), tag.disabled_rules),
                          tag.suggested_action, tag.reason]
                for column, value in enumerate(values):
                    item = value if isinstance(value, QTableWidgetItem) else QTableWidgetItem(value)
                    if column == 5:
                        item.setForeground(QColor(STATUS_OK if value == "Keep" else STATUS_WARN))
                    table.setItem(row, column, item)
                table.item(row, 0).setData(Qt.UserRole, index)
                shown += 1
            table.setSortingEnabled(True)
            page.count_label.setText(f"{shown} / {len(tags)} tags")
            return
        if page.mode == "density":
            table = page.metrics_table
            table.setRowCount(0)
            rows = []
            if report:
                rows += [("Scores", f"{k.title()}", format_score(v)) for k, v in report.scores.items()]
                rows += [("Density", k.replace("_", " "), "N/A" if v is None else str(v))
                         for k, v in report.density.items() if k != "top_recommendations"]
                rows += [("Recommendation", str(i + 1), text) for i, text in enumerate(report.density["top_recommendations"])]
                rows += [("Top issue", f"{issue['severity']} · {issue['code']} {issue['title']}",
                          f"{issue['count']} rules · e.g. {issue['example_rule']}") for issue in report.top_issues]
                rows += [("Usage coverage", k, str(v)) for k, v in report.usage_coverage.items()]
                rows += [("Notice", "Warning", w) for w in report.warnings]
                rows += [("Settings", "Config SHA-256", report.config_sha256)]
            shown = 0
            for section, metric, value in rows:
                if query and query not in f"{section} {metric} {value}".casefold():
                    continue
                row = table.rowCount()
                table.insertRow(row)
                for column, text in enumerate((section, metric, value)):
                    table.setItem(row, column, QTableWidgetItem(text))
                shown += 1
            page.count_label.setText(f"{shown} metrics")
            return
        table = page.items_table
        items = report.items if report else []
        in_mode = [i for i in items if i.analysis == page.mode]
        hide = page.hide_waived.isChecked()
        rows = [(index, item) for index, item in enumerate(items)
                if item.analysis == page.mode and (severity == "All severities" or item.severity == severity)
                and not (hide and item.waiver)
                and (not query or query in " ".join(map(str, asdict(item).values())).casefold())]
        table.setUpdatesEnabled(False)
        table.setSortingEnabled(False)
        table.setRowCount(len(rows))
        for row, (index, item) in enumerate(rows):
            table.setItem(row, 0, severity_item(item.severity))
            table.setItem(row, 1, status_item(item.waiver))
            table.setItem(row, 2, QTableWidgetItem(item.code))
            table.setItem(row, 3, QTableWidgetItem(item.title))
            table.setItem(row, 4, QTableWidgetItem(item.scope))
            table.setItem(row, 5, SortItem(str(item.position), int(item.position)))
            table.setItem(row, 6, QTableWidgetItem(item.rule))
            table.setItem(row, 7, QTableWidgetItem(item.message))
            table.item(row, 0).setData(Qt.UserRole, index)
        table.setSortingEnabled(True)
        table.sortItems(0, Qt.AscendingOrder)
        table.setUpdatesEnabled(True)
        waived = sum(1 for i in in_mode if i.waiver)
        page.count_label.setText(f"{len(rows)} / {len(in_mode)} {page.mode} items" + (f" · {waived} accepted" if waived else ""))

    def show_hygiene_item(self):
        page = self.hygiene_page
        table = page.items_table
        selected = table.selectedItems()
        if not selected or self.result is None or self.result.hygiene is None:
            return
        index = table.item(selected[0].row(), 0).data(Qt.UserRole)
        if index is None:
            return
        i = self.result.hygiene.items[index]
        color = SEVERITY_COLORS.get(i.severity, TEXT_MUTED)
        body = (f"<div style='font-family:\"Cascadia Mono\",Consolas,monospace;'>"
                f"<span style='color:{color}; font-weight:700;'>{html.escape(i.severity.upper())}</span>"
                f"<span style='color:{TEXT_FAINT};'> · </span><span style='color:{TEXT_PRIMARY};'>{html.escape(i.code)} {html.escape(i.title)}</span>"
                f"<span style='color:{TEXT_FAINT};'> · {html.escape(i.rule)} (position {i.position})</span><br>"
                f"<span style='color:{TEXT_FAINT};'>Scope: {html.escape(i.scope)}    Analysis: {html.escape(i.analysis)}    "
                f"Confidence: {html.escape(i.confidence)}"
                + (f"    Framework: {html.escape(i.framework)} {html.escape(i.control)}" if i.framework else "")
                + "</span><br><br>" + detail_block("FINDING", i.message)
                + (detail_block("EVIDENCE", i.evidence) if i.evidence else "")
                + detail_block("RECOMMENDED REVIEW", i.recommendation) + self._waiver_html(i.waiver) + "</div>")
        page.detail.setHtml(body)

    def show_hygiene_tag(self):
        page = self.hygiene_page
        table = page.tags_table
        selected = table.selectedItems()
        if not selected or self.result is None or self.result.hygiene is None:
            return
        index = table.item(selected[0].row(), 0).data(Qt.UserRole)
        if index is None:
            return
        tag = self.result.hygiene.tags[index]
        body = (f"<div style='font-family:\"Cascadia Mono\",Consolas,monospace;'>"
                f"<span style='color:{TEXT_PRIMARY}; font-weight:700;'>{html.escape(tag.tag)}</span>"
                f"<span style='color:{TEXT_FAINT};'> · {html.escape(tag.classification)} · {tag.frequency} rules "
                f"({tag.enabled_rules} enabled, {tag.disabled_rules} disabled)</span><br><br>"
                + detail_block("SUGGESTED ACTION", f"{tag.suggested_action} — {tag.reason}")
                + detail_block("RULES", ", ".join(tag.rules)) + "</div>")
        page.detail.setHtml(body)

    def open_hygiene_settings(self):
        if HygieneSettingsDialog(self).exec():
            self.notify("success", "Hygiene settings saved", "Re-scoring the current result…" if self.result else
                        "Settings apply to the next analysis.", 3000)
            if self.result is not None:
                self.rerun_hygiene()

    def rerun_hygiene(self):
        if self.estate is not None:
            results = [s.result for s in self.estate.successful]
        else:
            results = [self.result] if self.result is not None else []
        if not results:
            self.notify("info", "No result", "Run an analysis first.", 3000)
            return
        config, output = self.hygiene_config, self.output_dir or os.getcwd()

        def ok(reports):
            for result, report in zip(results, reports):
                result.hygiene = report
                result.metadata.update({"hygiene_score": report.scores.get("overall"), "hygiene_grade": report.grade,
                                        "hygiene_issue_count": report.counts["total"]})
                try:
                    hygiene.attach_trend(result, output)
                except OSError:
                    pass
                try:
                    self.register.apply(result, config)
                except Exception as exc:
                    log.warning("Waivers not re-applied: %s", exc)
            if self.result is not None:
                self.populate_hygiene()
                self._update_kpis(self.result)
                self.populate_dashboard()
            self.populate_risk_register()
            if self.estate is not None:
                self.populate_scopes_page()
                for page in self._scope_pages():
                    page.scope_tabs.populate(self.estate.scopes, self.scope_index)
            scores = [r.scores.get("overall") for r in reports if r.scores.get("overall") is not None]
            self.notify("success", "Hygiene re-scored",
                        f"{len(reports)} scope(s)" + (f" · lowest score {min(scores):.0f}" if scores else ""), 4000)
        start_task(self, lambda: [hygiene.run_hygiene(r.rules, r.shadows, config, objects=r.objects) for r in results], ok,
                   lambda message: self.notify("error", "Hygiene failed", message, 8000))

    # ----- detail dialogs -----

    def show_rule_details(self, item=None):
        if item is None:
            return
        first = self.rules_page.table.item(item.row(), 0)
        if first is None:
            return
        row = first.data(Qt.UserRole) or {}
        rule = self._find_rule(f"{row.get('Scope', '')}/{row.get('Location') or 'local'}", row.get("Name", ""))
        if rule is not None and self.result is not None:
            RuleDetailDialog(self, self.result, rule).exec()
            return
        text = "\n\n".join(f"{key}\n{value}" for key, value in row.items())
        DetailDialog("Rule Details", "Rule — complete fields", text, self, size=(900, 660)).exec()

    def show_merge_details(self, item=None):
        if item is None or self.result is None:
            return
        first = self.merges_page.table.item(item.row(), 0)
        if first is None:
            return
        index = first.data(Qt.UserRole)
        if index is None:
            return
        proposal = self.result.merges[index]
        text = "\n\n".join(f"{key}\n{value}" for key, value in asdict(proposal).items())
        DetailDialog("Merge Candidate", "Merge candidate — full details", text, self, size=(900, 620)).exec()

    def _overview_row(self, category: str, metric: str, value: str, description: str):
        table = self.overview_page.table
        row = table.rowCount()
        table.insertRow(row)
        table.setItem(row, 0, QTableWidgetItem(category))
        table.setItem(row, 1, QTableWidgetItem(metric))
        table.setItem(row, 2, QTableWidgetItem(value))
        table.setItem(row, 3, QTableWidgetItem(description))

    def populate_overview(self, rules: List[RuleLike], shadows: List[ShadowFinding],
                          merges: List[Proposal], source: str):
        table = self.overview_page.table
        table.setRowCount(0)
        if not rules:
            return
        total_rules = len(rules)
        disabled_rules = sum(1 for r in rules if r.disabled)
        enabled_rules = total_rules - disabled_rules
        allow_rules = sum(1 for r in rules if r.action.lower() == "allow")
        deny_rules = sum(1 for r in rules if r.action.lower() in ["deny", "drop"])
        zero_hit_rules = sum(1 for r in rules if r.hits_total == 0)
        total_hits = sum(r.hits_total or 0 for r in rules)
        avg_hits = total_hits / total_rules if total_rules > 0 else 0

        unique_apps, unique_services, unique_sources, unique_destinations, unique_zones = set(), set(), set(), set(), set()
        for rule in rules:
            unique_apps.update(rule.application)
            unique_services.update(rule.service)
            unique_sources.update(rule.source)
            unique_destinations.update(rule.destination)
            unique_zones.update(rule.fromzone + rule.tozone)
        for values in (unique_apps, unique_services, unique_sources, unique_destinations, unique_zones):
            values.discard("any")

        overview_data = [
            ("System", "Analysis Source", source, "Data source for this analysis"),
            ("System", "Analysis Date", now_iso(), "When this analysis was performed"),
            ("System", "Total Rules", str(total_rules), "Total number of security rules"),
            ("System", "Enabled Rules", str(enabled_rules), "Number of enabled rules"),
            ("System", "Disabled Rules", str(disabled_rules), "Number of disabled rules"),
            ("Actions", "Allow Rules", str(allow_rules), "Rules that allow traffic"),
            ("Actions", "Deny/Drop Rules", str(deny_rules), "Rules that deny or drop traffic"),
            ("Actions", "Allow Percentage", f"{(allow_rules/total_rules*100):.1f}%" if total_rules > 0 else "0%",
             "Percentage of rules that allow traffic"),
            ("Hit Counts", "Zero Hit Rules", str(zero_hit_rules), "Rules with no traffic hits"),
            ("Hit Counts", "Zero Hit Percentage", f"{(zero_hit_rules/total_rules*100):.1f}%" if total_rules > 0 else "0%",
             "Percentage of rules with no hits"),
            ("Hit Counts", "Total Hits", str(total_hits), "Sum of all rule hit counts"),
            ("Hit Counts", "Average Hits", f"{avg_hits:.1f}", "Average hits per rule"),
            ("Diversity", "Unique Applications", str(len(unique_apps)), "Number of unique applications referenced"),
            ("Diversity", "Unique Services", str(len(unique_services)), "Number of unique services referenced"),
            ("Diversity", "Unique Sources", str(len(unique_sources)), "Number of unique source addresses"),
            ("Diversity", "Unique Destinations", str(len(unique_destinations)), "Number of unique destination addresses"),
            ("Diversity", "Unique Zones", str(len(unique_zones)), "Number of unique zones referenced"),
            ("Analysis", "Shadowed Rules", str(len(shadows)), "Rules that are shadowed by earlier rules"),
            ("Analysis", "Merge Groups", str(len(merges)), "Groups of rules that could be merged"),
            ("Analysis", "Shadowed Percentage", f"{(len(shadows)/total_rules*100):.1f}%" if total_rules > 0 else "0%",
             "Percentage of rules that are shadowed"),
            ("Recommendations", "Usage Review", str(zero_hit_rules),
             "Verify counter window, resets and business cycles before any change"),
            ("Recommendations", "Merge Candidates", str(sum(len(m.source_rules) for m in merges)),
             "Total rules involved in merge proposals"),
            ("Recommendations", "Review Required", str(len(shadows) + len(merges)), "Rules requiring manual review"),
        ]
        for category, metric, value, description in overview_data:
            self._overview_row(category, metric, value, description)

    # ----- preview & export -----

    def preview_summary(self):
        if self.df_final is None:
            self.show_error("Run analysis first.")
            return
        head = self.df_final[["Position", "Name", "Action", "Rule Usage Hit Count", "Recommendation"]].head(25)
        text = tabulate(head, headers="keys", tablefmt="github", showindex=False)
        report = self.result.hygiene if self.result is not None else None
        if report is not None:
            issues = [(i["severity"], i["code"], i["title"], i["count"], i["example_rule"]) for i in report.top_issues]
            text = (f"Hygiene score: {format_score(report.scores.get('overall'))} ({report.grade})\n\n"
                    + tabulate(issues, headers=["Severity", "Code", "Issue", "Rules", "Example"], tablefmt="github")
                    + "\n\n" + text)
        DetailDialog("Preview Summary", "Analysis Summary", text, self, size=(1000, 700)).exec()

    def export_all(self):
        if self.result is None and self.estate is None:
            self.show_error("Run analysis first.")
            return
        if self._busy:
            return
        output = self.output_dir or os.getcwd()
        estate, result = self.estate, self.result
        if estate is not None and (estate.transport != "csv" or len(estate.scopes) > 1):
            job = lambda: export_estate(estate, output, xlsx=True, pdf=True)
            status = f"Writing one audit bundle per scope ({len(estate.scopes)} scopes) plus the estate summary…"
        else:
            def job():
                from reporting import export_audit_bundle
                return export_audit_bundle(result, output, pdf=True)
            status = "Writing audit bundle…"
        self._set_busy(True)
        self.analyze_page.cancel_button.setEnabled(False)
        self.set_status(status)
        worker = ExportWorker(job, self)
        worker.finished_ok.connect(self._on_export_done)
        worker.failed.connect(self._on_failed)
        self._worker = worker
        worker.start()

    def _on_export_done(self, path: str):
        self._set_busy(False)
        self.set_status(f"Audit bundle exported to {path}")
        per_scope = "panos_estate_" in os.path.basename(path)
        log.info("Exported %s", path)
        self.notify("success", "Audit bundles exported" if per_scope else "Audit bundle exported",
                    f"{path}\n" + ("index.html, executive_summary.pdf, results.sarif and one folder per device group / VSYS."
                                   if per_scope else "HTML, PDF, JSON, CSV, XLSX, SARIF, provenance and SHA-256 manifest."), 10000)



    # ----- dashboard -----

    def populate_dashboard(self):
        page, result = self.dashboard_page, self.result
        self.review_page.set_result(result)
        page.review_button.setText(f"Review queue  ·  {len(self.review_page.rows)}")
        report = result.hygiene if result is not None else None
        if result is None:
            page.headline.setText("Run an analysis, or open a saved report (Ctrl+O), to see the dashboard.")
            page.ring.set_score(None)
            page.ring_note.setText("")
            for widget in (page.dimensions, page.counts, page.changes, page.risk):
                widget.set_rows([])
            page.finding_bar.set_counts({})
            page.hygiene_bar.set_counts({})
            page.issues.setRowCount(0)
            page.compliance.setRowCount(0)
            page.evidence.setText("")
            page.changes_note.setText("")
            page.risk_note.setText("")
            return
        metadata = result.metadata
        page.headline.setText(f"{metadata.get('source', '')} · {len(result.rules)} rules · generated "
                              f"{str(metadata.get('generated_at', ''))[:19].replace('T', ' ')} UTC")
        score = report.scores.get("overall") if report else None
        adjusted = metadata.get("hygiene_score_adjusted")
        waived = (metadata.get("waived_findings") or 0) + (metadata.get("waived_hygiene") or 0)
        secondary = f"risk-adjusted {adjusted:.0f}" if adjusted is not None and waived else ""
        page.ring.set_score(score, report.grade if report else "", "HYGIENE SCORE", secondary)
        trend = report.trend if report else None
        if report is None:
            note = "Hygiene not run."
        elif trend:
            delta = trend["overall_delta"]
            note = f"{trend['direction']} {'' if delta is None else f'{delta:+.1f}'} vs {trend['previous_run'][:10]}"
        else:
            note = "First run of this source in the output folder."
        page.ring_note.setText(note)
        if report is not None:
            page.dimensions.set_rows([(name.title(), value, None, None) for name, value in report.scores.items() if name != "overall"])
            page.hygiene_bar.set_counts(report.severity_breakdown)
            issues = report.top_issues
        else:
            page.dimensions.set_rows([])
            page.hygiene_bar.set_counts({})
            issues = []
        page.finding_bar.set_counts({s: sum(f.severity == s for f in result.findings) for s in SEVERITY_ORDER})
        enabled = sum(1 for r in result.rules if not r.disabled)
        page.counts.set_rows([
            ("Enabled rules", enabled, STATUS_INFO, f"{enabled}/{len(result.rules)}"),
            ("Shadowed", len(result.shadows), STATUS_WARN if result.shadows else STATUS_OK, str(len(result.shadows))),
            ("Merge candidates", len(result.merges), STATUS_INFO, str(len(result.merges))),
            ("Counters known", metadata.get("known_counters", 0),
             STATUS_OK if metadata.get("known_counters") == len(result.rules) else STATUS_WARN,
             f"{metadata.get('known_counters', 0)}/{len(result.rules)}")])
        table = page.issues
        table.setSortingEnabled(False)
        table.setRowCount(len(issues))
        for row, issue in enumerate(issues):
            table.setItem(row, 0, severity_item(issue["severity"]))
            code = QTableWidgetItem(issue["code"])
            code.setData(Qt.UserRole, (issue["analysis"], issue["code"]))
            table.setItem(row, 1, code)
            table.setItem(row, 2, QTableWidgetItem(issue["title"]))
            table.setItem(row, 3, SortItem(str(issue["count"]), issue["count"]))
            table.setItem(row, 4, QTableWidgetItem(issue["example_rule"]))
        table.setSortingEnabled(True)
        matrix = compliance_matrix(report)
        table = page.compliance
        table.setSortingEnabled(False)
        table.setRowCount(len(matrix))
        for row, entry in enumerate(matrix):
            framework = QTableWidgetItem(entry["framework"])
            framework.setData(Qt.UserRole, entry["control"])
            framework.setToolTip(entry["title"])
            table.setItem(row, 0, framework)
            table.setItem(row, 1, QTableWidgetItem(entry["control"]))
            table.setItem(row, 2, severity_item(entry["severity"]))
            table.setItem(row, 3, SortItem(str(entry["rules"]), entry["rules"]))
        table.setSortingEnabled(True)
        changes = result.changes
        if changes:
            s = changes["summary"]
            page.changes.set_rows([
                ("Rules added", s["rules_added"], STATUS_INFO, None), ("Rules removed", s["rules_removed"], STATUS_WARN, None),
                ("Rules modified", s["rules_modified"], STATUS_WARN, None), ("Moved / renamed", s["rules_moved"] + s["rules_renamed"],
                                                                            STATUS_INFO, None),
                ("New findings", s["findings_new"], STATUS_FAIL, None), ("Resolved findings", s["findings_resolved"], STATUS_OK, None)])
            delta = s["score_delta"]
            page.changes_note.setText(f"Baseline {changes['baseline']['generated_at'][:16].replace('T', ' ')} · score "
                                      f"{'N/A' if delta is None else f'{delta:+.1f}'}"
                                      + (" · identical snapshot" if changes.get("identical_snapshot") else "")
                                      + (" · object inventory changed" if s.get("object_inventory_changed") else ""))
        else:
            page.changes.set_rows([])
            page.changes_note.setText("No earlier export of this source in the output folder. Use Changes → Compare with… "
                                      "to choose a baseline.")
        counts = self.register.counts()
        page.risk.set_rows([("Accepted here", waived, STATUS_OK, None), ("Active waivers", counts["active"], STATUS_INFO, None),
                            ("Expiring ≤ 30 d", len(self.register.expiring(30)), STATUS_WARN, None),
                            ("Expired", counts["expired"], STATUS_FAIL, None)])
        page.risk_note.setText("Waived items stay in every report and are excluded from CI thresholds only." if waived else
                               "Right-click a finding or hygiene item to accept a documented risk.")
        resolution = metadata.get("object_resolution") or {}
        provenance = result.provenance or {}
        lines = [f"objects: {resolution.get('mode', 'literal')}"]
        if resolution.get("mode") == "objects":
            lines.append(f"resolved {resolution.get('resolved', 0)}/{resolution.get('references', 0)} values · namespaces "
                         f"{', '.join(resolution.get('namespaces', []))}")
            if resolution.get("unresolved_examples"):
                lines.append("unresolved: " + ", ".join(resolution["unresolved_examples"][:6]))
        lines.append(f"snapshot {metadata.get('snapshot_sha256', '')[:24]}…")
        if provenance:
            lines.append(f"{provenance.get('operations', 0)} read operations · {provenance.get('transport', '')} · "
                         f"by {provenance.get('operator', '')}")
            evidence = provenance.get("evidence") or {}
            if evidence:
                lines.append(f"file {evidence.get('file')} sha256 {str(evidence.get('sha256', ''))[:16]}…")
        if metadata.get("loaded_from"):
            lines.append(f"opened from {metadata['loaded_from']}")
        page.evidence.setText("\n".join(lines))

    def drill_dimension(self, label: str):
        name = label.lower()
        if name == "shadow":
            self.findings_page.search.setText("covers this rule")
            self.switchTo(self.findings_page)
            return
        mode = {"security": "lint"}.get(name, name)
        if mode in {"usage", "lint", "lifecycle", "compliance"}:
            self.hygiene_page.search.setText("Security" if name == "security" else "")
            self.set_hygiene_mode(mode)
            self.switchTo(self.hygiene_page)

    def drill_finding_severity(self, severity: str):
        combo = self.findings_page.severity_combo
        if severity in [combo.itemText(i) for i in range(combo.count())]:
            combo.setCurrentText(severity)
        self.switchTo(self.findings_page)

    def drill_hygiene_severity(self, severity: str):
        self.hygiene_page.severity_combo.setCurrentText(severity)
        if self.hygiene_page.mode in {"tags", "density"}:
            self.set_hygiene_mode("lint")
        self.switchTo(self.hygiene_page)

    def open_top_issue(self, item=None):
        if item is None:
            return
        cell = self.dashboard_page.issues.item(item.row(), 1)
        if cell is None or not cell.data(Qt.UserRole):
            return
        analysis, code = cell.data(Qt.UserRole)
        self.hygiene_page.severity_combo.setCurrentText("All severities")
        self.hygiene_page.search.setText(code)
        self.set_hygiene_mode(analysis)
        self.switchTo(self.hygiene_page)

    def open_compliance_control(self, item=None):
        if item is None:
            return
        cell = self.dashboard_page.compliance.item(item.row(), 0)
        if cell is None:
            return
        self.hygiene_page.severity_combo.setCurrentText("All severities")
        self.hygiene_page.search.setText(str(cell.data(Qt.UserRole) or ""))
        self.set_hygiene_mode("compliance")
        self.switchTo(self.hygiene_page)

    # ----- changes (drift) -----

    def set_changes_mode(self, mode: str):
        self.changes_page.mode = mode
        self.changes_page.segment.setCurrentItem(mode)
        self.populate_changes()

    def _change_rows(self):
        changes = self.result.changes if self.result is not None else None
        if not changes:
            return []
        rows = []
        for change in changes["rules"]:
            rows.append(("rule", change["change"], "", change["scope"], change["rule"], change["detail"], change))
        for kind, key in (("finding", "findings"), ("hygiene", "hygiene")):
            for change in changes[key]:
                rows.append((kind, change["change"], change["severity"], change["scope"], change["rule"],
                             f"{change['code']}: {change['detail']}", change))
        for item in changes.get("escalations", ()):
            kind = "finding" if item["kind"] == "findings" else "hygiene"
            detail = f"{item['prior_severity']} → {item['severity']}"
            if item["prior_waiver"]:
                detail += f" · waiver {item['prior_waiver']} no longer applies"
            rows.append((kind, "escalated", item["severity"], item["scope"], item["rule"], detail,
                         dict(item, detail=detail, change="escalated", code=kind)))
        return rows

    def populate_changes(self):
        page = self.changes_page
        changes = self.result.changes if self.result is not None else None
        labels = {"Added": "rules_added", "Removed": "rules_removed", "Modified": "rules_modified", "Moved": "rules_moved",
                  "Renamed": "rules_renamed", "New findings": "findings_new", "Resolved": "findings_resolved"}
        if not changes:
            for block in page.stats.values():
                block.set_value("—")
            page.baseline_label.setText("No baseline for this scope. With 'Compare with the previous run' on, each analysis is "
                                        "compared with the latest earlier export of the same source; or choose Compare with…")
            page.table.setRowCount(0)
            page.count_label.setText("")
            page.detail.setHtml(f"<span style='color:{TEXT_FAINT};'>Changes appear here after a comparison.</span>")
            return
        summary = changes["summary"]
        for label, key in labels.items():
            value = summary[key]
            color = (STATUS_FAIL if label == "New findings" else STATUS_OK if label == "Resolved" else STATUS_WARN) if value else None
            page.stats[label].set_value(str(value), color)
        delta = summary["score_delta"]
        page.stats["Score Δ"].set_value("N/A" if delta is None else f"{delta:+.1f}",
                                        None if not delta else STATUS_OK if delta > 0 else STATUS_FAIL)
        base = changes["baseline"]
        page.baseline_label.setText(f"Baseline {base['generated_at'][:19].replace('T', ' ')} UTC · {base['path']}"
                                    + (" · identical snapshot" if changes.get("identical_snapshot") else "")
                                    + (f" · {summary.get('rules_with_resolution_changes', 0)} rules with changed objects"
                                       if summary.get("resolution_compared") else " · no object value comparison")
                                    + (" · source differs" if changes.get("source_mismatch") else ""))
        query = page.search.text().casefold()
        rows = [r for r in self._change_rows() if (page.mode == "all" or r[0] == page.mode)
                and (not query or query in " ".join(map(str, r[:6])).casefold())]
        table = page.table
        table.setUpdatesEnabled(False)
        table.setSortingEnabled(False)
        table.setRowCount(len(rows))
        colors = {"added": STATUS_INFO, "removed": STATUS_FAIL, "modified": STATUS_WARN, "moved": TEXT_MUTED,
                  "renamed": TEXT_MUTED, "new": STATUS_FAIL, "resolved": STATUS_OK, "escalated": STATUS_FAIL}
        for row, (kind, change, severity, scope, rule, detail, payload) in enumerate(rows):
            kind_item = QTableWidgetItem(kind)
            kind_item.setData(Qt.UserRole, payload)
            table.setItem(row, 0, kind_item)
            change_item = QTableWidgetItem(change)
            change_item.setForeground(QColor(colors.get(change, TEXT_MUTED)))
            change_item.setFont(mono_font(9, bold=True))
            table.setItem(row, 1, change_item)
            table.setItem(row, 2, severity_item(severity) if severity else SortItem("", 9))
            table.setItem(row, 3, QTableWidgetItem(scope))
            table.setItem(row, 4, QTableWidgetItem(rule))
            table.setItem(row, 5, QTableWidgetItem(detail))
        table.setSortingEnabled(True)
        table.setUpdatesEnabled(True)
        page.count_label.setText(f"{len(rows)} / {len(self._change_rows())} changes")

    def show_change(self):
        table = self.changes_page.table
        items = table.selectedItems()
        if not items:
            return
        payload = table.item(items[0].row(), 0).data(Qt.UserRole) or {}
        body = "<div style='font-family:\"Cascadia Mono\",Consolas,monospace;'>"
        body += (f"<span style='color:{TEXT_PRIMARY}; font-weight:700;'>{html.escape(str(payload.get('change', '')).upper())}</span>"
                 f"<span style='color:{TEXT_FAINT};'> · {html.escape(str(payload.get('rule', '')))} · "
                 f"{html.escape(str(payload.get('scope', '')))}</span><br><br>")
        if payload.get("fields"):
            for change in payload["fields"]:
                body += detail_block(change["field"].upper(), f"{change['before']}  →  {change['after']}")
        elif "position_before" in payload:
            before, after = payload.get("position_before"), payload.get("position_after")
            body += detail_block("POSITION", f"{'—' if before is None else before} → {'—' if after is None else after}")
            body += detail_block("DETAIL", str(payload.get("detail", "")))
        else:
            body += detail_block("ITEM", f"{payload.get('severity', '')} {payload.get('code', '')} · id {payload.get('id', '')}")
            body += detail_block("DETAIL", str(payload.get("detail", "")))
        self.changes_page.detail.setHtml(body + "</div>")

    def open_change_rule(self, item=None):
        if item is None:
            return
        payload = self.changes_page.table.item(item.row(), 0).data(Qt.UserRole) or {}
        if payload.get("change") in {"removed", "resolved"}:
            self.notify("info", "Not in the current policy", "The rule or item exists only in the baseline.", 3000)
            return
        self.open_rule(payload.get("scope", ""), payload.get("rule", ""))

    def _compare_current(self, path: Optional[str]):
        targets = [s.result for s in self.estate.successful] if self.estate is not None else (
            [self.result] if self.result is not None else [])
        if not targets:
            self.notify("info", "No result", "Run an analysis or open a saved report first.", 3000)
            return
        output = self.output_dir or os.getcwd()

        def work():
            # Read-only in the worker thread: compute the change reports; results are updated on the UI thread.
            outcome = []
            for result in targets:
                source = result.metadata.get("source", "")
                try:
                    baseline = resolve_baseline(path, source, output) if path else find_baseline(output, source)
                    outcome.append(compare_bundle(load_baseline(baseline), result) if baseline else None)
                except (OSError, ValueError) as exc:
                    outcome.append(exc)
            return outcome

        def ok(outcome):
            for result, change in zip(targets, outcome):
                if isinstance(change, dict):
                    if change["baseline"]["source"] != result.metadata.get("source", ""):
                        change["source_mismatch"] = True
                    result.changes = change
            compared = sum(1 for o in outcome if isinstance(o, dict))
            errors = [str(o) for o in outcome if isinstance(o, Exception)]
            self.populate_changes()
            self.populate_dashboard()
            self.populate_scopes_page()
            if errors:
                self.notify("error", "Comparison failed", errors[0], 8000)
            elif compared:
                self.notify("success", "Compared with baseline", f"{compared} scope(s) compared.", 4000)
            else:
                self.notify("warning", "No matching baseline",
                            "No earlier bundle with the same source was found." if not path else
                            "The chosen folder has no bundle for this source.", 6000)
        start_task(self, work, ok, lambda message: self.notify("error", "Comparison failed", message, 8000))

    def compare_with_bundle(self):
        folder = QFileDialog.getExistingDirectory(self, "Baseline audit bundle (panos_* or panos_estate_*)",
                                                  self.output_dir or os.getcwd())
        if folder:
            self._compare_current(folder)

    def compare_with_previous(self):
        self._compare_current(None)

    def clear_comparison(self):
        results = [s.result for s in self.estate.successful] if self.estate is not None else (
            [self.result] if self.result is not None else [])
        for result in results:
            result.changes = None
        self.populate_changes()
        self.populate_dashboard()
        self.populate_scopes_page()

    # ----- accepted-risk register -----

    def _all_results(self):
        if self.estate is not None:
            return [s.result for s in self.estate.successful]
        return [self.result] if self.result is not None else []

    def _reapply_waivers(self):
        for result in self._all_results():
            try:
                self.register.apply(result, self.hygiene_config)
            except Exception as exc:
                log.warning("Waiver application failed: %s", exc)
        if self.result is not None:
            self.apply_filters()
            self.apply_hygiene_filters()
            self._update_kpis(self.result)
        self.populate_dashboard()
        self.populate_scopes_page()
        self.populate_risk_register()

    def _save_register(self) -> bool:
        if self.register.path is None:
            return True
        try:
            self.register.save()
            return True
        except OSError as exc:
            self.notify("error", "Could not save the risk register", str(exc), 8000)
            return False

    def populate_risk_register(self):
        page = self.risk_page
        counts = self.register.counts()
        matched: Dict[str, int] = {}
        for result in self._all_results():
            for item in list(result.findings) + (list(result.hygiene.items) if result.hygiene else []):
                if getattr(item, "waiver", ""):
                    matched[item.waiver] = matched.get(item.waiver, 0) + 1
        page.stats["Active"].set_value(str(counts["active"]), STATUS_OK if counts["active"] else None)
        expiring = self.register.expiring(30)
        page.stats["Expiring ≤ 30 d"].set_value(str(len(expiring)), STATUS_WARN if expiring else None)
        page.stats["Expired"].set_value(str(counts["expired"]), STATUS_FAIL if counts["expired"] else None)
        page.stats["Revoked"].set_value(str(counts["revoked"]))
        page.stats["Items accepted now"].set_value(str(sum(matched.values())))
        page.path_label.setText(f"Register: {self.register.path or '(in memory — self-test mode)'}")
        show_closed = page.show_closed.isChecked()
        waivers = [w for w in self.register.waivers if show_closed or w.status() == "active"]
        table = page.table
        table.setSortingEnabled(False)
        table.setRowCount(len(waivers))
        colors = {"active": STATUS_OK, "expired": STATUS_FAIL, "revoked": TEXT_FAINT}
        for row, waiver in enumerate(waivers):
            status = waiver.status()
            days = waiver.days_left()
            status_cell = SortItem(status.upper(), {"active": 0, "expired": 1, "revoked": 2}[status])
            status_cell.setForeground(QColor(colors[status] if not (status == "active" and days is not None and days <= 30) else STATUS_WARN))
            status_cell.setFont(mono_font(9, bold=True))
            status_cell.setData(Qt.UserRole, waiver.id)
            table.setItem(row, 0, status_cell)
            values = [waiver.id, waiver.target_label(), waiver.owner, waiver.approved_by, waiver.ticket, waiver.expires]
            for column, value in enumerate(values, 1):
                table.setItem(row, column, QTableWidgetItem(value))
            table.setItem(row, 7, SortItem("—" if days is None else str(days), -99999 if days is None else days))
            table.setItem(row, 8, SortItem(str(matched.get(waiver.id, 0)), matched.get(waiver.id, 0)))
            table.setItem(row, 9, QTableWidgetItem(waiver.justification))
        table.setSortingEnabled(True)
        page.count_label.setText(f"{len(waivers)} / {len(self.register.waivers)} waivers")
        if not waivers:
            page.detail.setHtml(f"<span style='color:{TEXT_FAINT};'>No waivers yet. Right-click a finding or hygiene item and "
                                f"choose Accept risk… to document an accepted risk.</span>")

    def _selected_waiver_id(self) -> Optional[str]:
        table = self.risk_page.table
        row = table.currentRow()
        if row < 0 or not table.selectedItems():
            self.notify("info", "Select a waiver", "Choose a row in the risk register first.", 3000)
            return None
        return table.item(row, 0).data(Qt.UserRole)

    def show_waiver(self):
        table = self.risk_page.table
        if table.currentRow() < 0 or not table.selectedItems():
            return
        try:
            waiver = self.register.get(table.item(table.currentRow(), 0).data(Qt.UserRole))
        except KeyError:
            return
        status = waiver.status()
        body = "<div style='font-family:\"Cascadia Mono\",Consolas,monospace;'>"
        body += (f"<span style='color:{TEXT_PRIMARY}; font-weight:700;'>{html.escape(waiver.id)}</span>"
                 f"<span style='color:{TEXT_FAINT};'> · {status} · expires {html.escape(waiver.expires)} "
                 f"({waiver.days_left()} days)</span><br><br>")
        body += detail_block("TARGET", waiver.target_label())
        body += detail_block("JUSTIFICATION", waiver.justification)
        body += detail_block("OWNER / APPROVER / TICKET", f"{waiver.owner} / {waiver.approved_by or '—'} / {waiver.ticket or '—'}")
        body += detail_block("CREATED", f"{waiver.created} by {waiver.created_by}")
        if waiver.revoked:
            body += detail_block("REVOKED", f"{waiver.revoked} by {waiver.revoked_by}")
        if waiver.notes:
            body += detail_block("NOTES", waiver.notes)
        self.risk_page.detail.setHtml(body + "</div>")

    def _edit_waiver_dialog(self, waiver: Waiver, title: str, context: str = "") -> Optional[Waiver]:
        dialog = WaiverDialog(self, waiver, title, context)
        return dialog.saved if dialog.exec() else None

    def add_waiver(self):
        blank = Waiver(justification="", owner="", expires=QDate.currentDate().addDays(90).toString("yyyy-MM-dd"))
        waiver = self._edit_waiver_dialog(blank, "Add waiver")
        if waiver is not None:
            self.register.add(waiver)
            if self._save_register():
                self._reapply_waivers()
                self.notify("success", "Waiver added", f"{waiver.id} · {waiver.target_label()}", 4000)

    def edit_waiver(self):
        waiver_id = self._selected_waiver_id()
        if waiver_id is None:
            return
        updated = self._edit_waiver_dialog(self.register.get(waiver_id), f"Edit waiver {waiver_id}")
        if updated is not None:
            self.register.update(updated)
            if self._save_register():
                self._reapply_waivers()

    def renew_waiver(self):
        waiver_id = self._selected_waiver_id()
        if waiver_id is None:
            return
        waiver = self.register.get(waiver_id)
        if waiver.revoked:
            self.notify("warning", "Revoked waiver", "A revoked waiver cannot be renewed; add a new one.", 4000)
            return
        renewed = replace(waiver, expires=QDate.currentDate().addDays(90).toString("yyyy-MM-dd"),
                          created=QDate.currentDate().toString("yyyy-MM-dd"))
        try:
            self.register.update(renewed)
        except ValueError as exc:
            self.notify("error", "Renewal failed", str(exc), 6000)
            return
        if self._save_register():
            self._reapply_waivers()
            self.notify("success", "Waiver renewed", f"{waiver_id} now expires {renewed.expires}", 4000)

    def revoke_waiver(self):
        waiver_id = self._selected_waiver_id()
        if waiver_id is None:
            return
        box = MessageBox("Revoke waiver", f"Revoke {waiver_id}? The risk becomes active again in every result. The waiver is "
                                          f"kept in the register, marked revoked, for the audit trail.", self)
        box.yesButton.setText("Revoke")
        if box.exec():
            self.register.revoke(waiver_id)
            if self._save_register():
                self._reapply_waivers()

    def reload_waivers(self):
        try:
            self.register.load()
        except ValueError as exc:
            self.notify("error", "Risk register unreadable", str(exc), 8000)
            return
        self._reapply_waivers()
        self.notify("info", "Risk register reloaded", f"{len(self.register.waivers)} waivers", 2500)

    def accept_risk(self, kind: str, item):
        label = item.code if kind == "hygiene" else item.category
        context = f"{item.severity.upper()} · {label} · {item.rule} (position {item.position}, {item.scope})"
        draft = waiver_for(item, kind, expires=QDate.currentDate().addDays(90).toString("yyyy-MM-dd"))
        waiver = self._edit_waiver_dialog(draft, "Accept risk", context)
        if waiver is not None:
            self.register.add(waiver)
            if self._save_register():
                self._reapply_waivers()
                self.notify("success", "Risk accepted", f"{waiver.id} · expires {waiver.expires}", 4000)

    def accept_risk_for_rule(self, rule: RuleLike):
        scope = f"{rule.scope}/{rule.location or 'local'}"
        draft = Waiver(justification="", owner="", expires=QDate.currentDate().addDays(90).toString("yyyy-MM-dd"),
                       rule=rule.name, scope=scope, code="*")
        waiver = self._edit_waiver_dialog(draft, "Accept risk for a rule",
                                          f"Every finding and hygiene item of {rule.name} ({scope}). Narrow the code to "
                                          f"limit it, e.g. SEC00*.")
        if waiver is not None:
            self.register.add(waiver)
            if self._save_register():
                self._reapply_waivers()
                self.notify("success", "Risk accepted", f"{waiver.id} · {waiver.target_label()}", 4000)

    def _waiver_html(self, waiver_id: str) -> str:
        if not waiver_id:
            return ""
        if self.result and self.result.waivers:
            for record in self.result.waivers.get("waivers", ()):
                if record.get("id") == waiver_id:
                    return detail_block("ACCEPTED RISK", f"{waiver_id} · owner {record.get('owner', '')} · "
                                        f"expires {record.get('expires', '')} — {record.get('justification', '')}")
        try:
            waiver = self.register.get(waiver_id)
        except KeyError:
            return detail_block("ACCEPTED RISK", f"{waiver_id} (not in the current register)")
        return detail_block("ACCEPTED RISK", f"{waiver.id} · owner {waiver.owner} · expires {waiver.expires} — {waiver.justification}")

    # ----- context menus, copy and rule detail -----

    def _selected_finding(self):
        table = self.findings_page.table
        items = table.selectedItems()
        if not items or self.result is None:
            return None
        index = table.item(items[0].row(), 0).data(Qt.UserRole)
        return None if index is None else self.result.findings[index]

    def _selected_hygiene(self):
        table = self.hygiene_page.items_table
        items = table.selectedItems()
        if not items or self.result is None or self.result.hygiene is None:
            return None
        index = table.item(items[0].row(), 0).data(Qt.UserRole)
        return None if index is None else self.result.hygiene.items[index]

    def finding_menu(self, pos):
        table = self.findings_page.table
        row = table.rowAt(pos.y())
        if row < 0:
            return
        table.selectRow(row)
        finding = self._selected_finding()
        if finding is None:
            return
        entries = [(FIF.VIEW, "Open rule…", lambda: self.open_rule(finding.scope, finding.rule)),
                   (FIF.FILTER, "Show only this rule", lambda: self.findings_page.search.setText(finding.rule)), None]
        if finding.waiver:
            entries.append((FIF.CERTIFICATE, f"Show waiver {finding.waiver}", lambda: self.show_waiver_by_id(finding.waiver)))
        else:
            entries.append((FIF.ACCEPT, "Accept risk…", lambda: self.accept_risk("finding", finding)))
        entries += [None, (FIF.COPY, "Copy row", lambda: copy_text(table_text(table, row))),
                    (FIF.COPY, "Copy finding id", lambda: copy_text(finding.id))]
        make_menu(self, entries).exec(QCursor.pos())

    def hygiene_menu(self, pos):
        table = self.hygiene_page.items_table
        row = table.rowAt(pos.y())
        if row < 0:
            return
        table.selectRow(row)
        item = self._selected_hygiene()
        if item is None:
            return
        entries = [(FIF.VIEW, "Open rule…", lambda: self.open_rule(item.scope, item.rule)),
                   (FIF.FILTER, f"Show only {item.code}", lambda: self.hygiene_page.search.setText(item.code)), None]
        if item.waiver:
            entries.append((FIF.CERTIFICATE, f"Show waiver {item.waiver}", lambda: self.show_waiver_by_id(item.waiver)))
        else:
            entries.append((FIF.ACCEPT, "Accept risk…", lambda: self.accept_risk("hygiene", item)))
        entries += [None, (FIF.COPY, "Copy row", lambda: copy_text(table_text(table, row))),
                    (FIF.COPY, "Copy item id", lambda: copy_text(item.id))]
        make_menu(self, entries).exec(QCursor.pos())

    def rule_menu(self, pos):
        table = self.rules_page.table
        row = table.rowAt(pos.y())
        if row < 0:
            return
        table.selectRow(row)
        data = table.item(row, 0).data(Qt.UserRole) or {}
        scope = f"{data.get('Scope', '')}/{data.get('Location') or 'local'}"
        name = data.get("Name", "")
        entries = [(FIF.VIEW, "Open rule…", lambda: self.open_rule(scope, name)),
                   (FIF.PLAY, "Try a flow…", lambda: self.trace_rule(self._find_rule(scope, name))),
                   (FIF.FLAG, "Show its findings", lambda: (self.findings_page.search.setText(name),
                                                            self.switchTo(self.findings_page))),
                   None, (FIF.COPY, "Copy row", lambda: copy_text(table_text(table, row))),
                   (FIF.COPY, "Copy rule name", lambda: copy_text(name))]
        make_menu(self, entries).exec(QCursor.pos())

    def show_waiver_by_id(self, waiver_id: str):
        self.switchTo(self.risk_page)
        table = self.risk_page.table
        for row in range(table.rowCount()):
            if table.item(row, 0) is not None and table.item(row, 0).data(Qt.UserRole) == waiver_id:
                table.selectRow(row)
                return

    def _find_rule(self, scope_label: str, name: str) -> Optional[RuleLike]:
        if self.result is None:
            return None
        for rule in self.result.rules:
            if rule.name == name and f"{rule.scope}/{rule.location or 'local'}" == scope_label:
                return rule
        candidates = [r for r in self.result.rules if r.name == name and (not scope_label or r.scope == scope_label)]
        return candidates[0] if len(candidates) == 1 else None

    def open_rule(self, scope_label: str, name: str):
        rule = self._find_rule(scope_label, name)
        if rule is None:
            self.notify("info", "Rule not found", f"{name} is not in the current scope.", 3000)
            return
        RuleDetailDialog(self, self.result, rule).exec()

    def open_selected_finding_rule(self):
        finding = self._selected_finding()
        if finding is not None:
            self.open_rule(finding.scope, finding.rule)

    def open_selected_hygiene_rule(self):
        item = self._selected_hygiene()
        if item is not None:
            self.open_rule(item.scope, item.rule)

    # ----- offline demo, traffic and saved reports -----

    def trace_rule(self, rule):
        if self.result is not None and rule is not None:
            self.traffic_page.prepare_rule(rule)
            self.switchTo(self.traffic_page)

    def demo(self):
        if self._busy or self.traffic_page.running:
            return
        try:
            cases = load_suite(EXAMPLES / "flows.json")
            sample = analyze_estate(ConfigXMLReader(SAMPLE_CONFIG), "offline-demo", hygiene_config=self.hygiene_config)
            if not sample.successful:
                raise ValueError("Could not read the bundled sample policy.")
        except (OSError, ValueError) as exc:
            self.notify("error", "Demo could not load", str(exc))
            return
        self._apply_estate(sample)
        lab = self.traffic_page
        if not lab.cases:
            lab.cases = cases
            lab.render_suite()
        lab.show_case(cases[0])
        self.switchTo(lab)
        self.set_status("Offline demo loaded. The input settings above are unchanged.")

    def verify_files(self):
        if self._busy:
            return
        path = QFileDialog.getExistingDirectory(self, "Verify an audit bundle or estate folder",
                                                self.output_dir or os.getcwd())
        if not path:
            return
        self.set_status("Checking the audit files against their manifests…")

        def show(check):
            self.set_status(check.summary)
            lines = [check.root, "", check.summary]
            if check.manifest_sha256:
                lines += ["", "Root manifest SHA-256", check.manifest_sha256]
            lines += ["", "Compare the digest with an independently retained copy to authenticate the manifest.", ""]
            lines += [str(issue) for issue in check.issues]
            DetailDialog("Report integrity", check.status.title(), "\n".join(lines), self, size=(800, 440)).exec()

        start_task(self, lambda: verify_report(path), show, lambda message: self.notify("error", "Verification failed", message))

    def open_report(self):
        if self._busy:
            return
        folder = QFileDialog.getExistingDirectory(self, "Open a saved audit report (panos_* or panos_estate_* folder)",
                                                  self.output_dir or os.getcwd())
        if not folder:
            return
        self.set_status(f"Checking saved report {folder}…")
        self._set_busy(True)
        self.analyze_page.cancel_button.setEnabled(False)

        def work():
            check = verify_report(folder)
            if check.status == "invalid":
                return check, None
            return check, load_report(folder)

        def ok(outcome):
            self._set_busy(False)
            check, estate = outcome
            if estate is None:
                self.set_status("Integrity check failed. Previous results retained.")
                details = "\n".join(str(issue) for issue in check.issues)
                DetailDialog("Report integrity", check.summary, details, self, size=(820, 460)).exec()
                return
            # Retain the historical acceptance decisions in the saved snapshot.
            # An explicit register change or re-score applies current local waivers.
            self._apply_estate(estate)
            self.set_status(f"{check.summary}  {folder}")
            self.notify("success" if check.ok else "warning", "Saved report opened",
                        check.summary + " Showing risk decisions from the saved audit.", 6000)
        start_task(self, work, ok, self._on_failed)

    def _install_shortcuts(self):
        bindings = [("Ctrl+R", self.run_analyze), ("F5", self.run_analyze), ("Ctrl+E", self.export_all),
                    ("Ctrl+O", self.open_report), ("Ctrl+F", self.focus_search), ("Ctrl+D", lambda: self.switchTo(self.dashboard_page)),
                    ("Ctrl+K", lambda: self.switchTo(self.risk_page)), ("F1", self.show_shortcuts),
                    ("Ctrl+T", lambda: self.switchTo(self.traffic_page)),
                    ("Ctrl+J", lambda: self.switchTo(self.review_page)), ("Ctrl+Shift+V", self.verify_files),
                    ("Escape", lambda: self.cancel_analysis() if self._busy else None)]
        self._shortcuts = []
        for keys, slot in bindings:
            shortcut = QShortcut(QKeySequence(keys), self)
            shortcut.setContext(Qt.ApplicationShortcut)
            shortcut.activated.connect(slot)
            self._shortcuts.append(shortcut)

    def focus_search(self):
        current = self.stackedWidget.currentWidget() if hasattr(self, "stackedWidget") else None
        for page in (self.findings_page, self.hygiene_page, self.rules_page, self.changes_page, self.review_page):
            if current is page:
                page.search.setFocus()
                page.search.selectAll()
                return
        self.switchTo(self.findings_page)
        self.findings_page.search.setFocus()

    def show_shortcuts(self):
        text = "\n".join([
            "Ctrl+R / F5   Run the analysis (Fetch, Import or Analyze Config)",
            "Esc           Cancel a running analysis",
            "Ctrl+E        Export reports (HTML, JSON, CSV, XLSX, PDF, SARIF)",
            "Ctrl+O        Open a saved audit report for offline review",
            "Ctrl+F        Search the current page",
            "Ctrl+D        Dashboard",
            "Ctrl+J        Review queue",
            "Ctrl+T        Traffic Lab",
            "Ctrl+Shift+V  Check an audit folder against its manifests",
            "Ctrl+K        Risk register",
            "F1            This list",
            "",
            "Tables",
            "  Double-click a finding, hygiene item or rule   Rule detail (fields, resolved objects, every item)",
            "  Right-click                                    Accept risk, filter, copy",
            "Dashboard",
            "  Click a dimension bar or severity segment      Drill into the matching items",
        ])
        DetailDialog("Keyboard shortcuts", "Keyboard shortcuts and gestures", text, self, size=(760, 460)).exec()


# -----------------------------
# Offline self-check (packaged distribution)
# -----------------------------
def run_self_test(output: str) -> int:
    window = None
    try:
        window = MainWindow(load_settings=False)
        window.hide()
        sample = RuleLike(name="self-check temp", position=1, action="allow", fromzone=["trust"], tozone=["untrust"],
            source=["any"], destination=["any"], application=["any"], service=["any"], source_user=["any"],
            url_category=["any"], schedule=None, log_setting=None, log_start=False, log_end=True,
            profile_setting=None, disabled=False, negate_source=False, negate_destination=False, location="local",
            tags=["temp"], hits_total=0, created="2020-01-01 00:00:00")
        result = analyze([sample], source="offline self-check")
        second = analyze([replace(sample, scope="DG-B")], source="offline self-check DG-B")
        estate = EstateResult("self-check", {"device_type": "panorama"}, "api",
                              [ScopeResult("DG-A", ["pre", "post"], result), ScopeResult("DG-B", ["pre", "post"], second),
                               ScopeResult("DG-C", ["pre", "post"], error="simulated read failure")])
        window._apply_estate(estate)
        QApplication.processEvents()
        if window.findings_page.table.rowCount() == 0:
            raise RuntimeError("Findings view did not populate")
        if window.hygiene_page.scope_tabs.bar.count() != 3 or window.scopes_page.table.rowCount() != 3:
            raise RuntimeError("Scope tabs did not populate")
        window.select_scope(1)
        window.select_scope(2)
        if window.result is not second:
            raise RuntimeError("Scope tab selection failed")
        window.set_hygiene_mode("lint")
        QApplication.processEvents()
        if window.hygiene_page.items_table.rowCount() == 0:
            raise RuntimeError("Hygiene view did not populate")
        connection = window.connections.add(Connection(name="self-check", host="fw.example"))
        window.connections.set_key(connection.id, "self-check-key")
        window.refresh_connections(connection.id)
        if window.connections_page.table.rowCount() != 1:
            raise RuntimeError("Connections view did not populate")
        window.toggle_connection(connection.id)
        if window.connections.get(connection.id).enabled:
            raise RuntimeError("Connection toggle failed")
        ssh_connection = window.connections.add(Connection(name="self-check-ssh", host="fw2.example", transport="ssh",
                                                           ssh_username="readonly"))
        window.connections.set_ssh_password(ssh_connection.id, "self-check-password")
        window.refresh_connections(ssh_connection.id)
        if window.connections_page.table.rowCount() != 2 or window.credential_summary(ssh_connection)[1]:
            raise RuntimeError("SSH connection view did not reflect the untrusted host key")
        window.connections.forget_credentials(ssh_connection.id)
        if window.connections.get_ssh_password(ssh_connection.id):
            raise RuntimeError("Forget credentials did not clear the SSH password")
        import paramiko  # noqa: F401 — the SSH fallback must be bundled in packaged builds
        from reporting import export_audit_bundle
        # Dashboard, accepted risk and the rule detail view.
        window.select_scope(0)
        window.switchTo(window.dashboard_page)
        QApplication.processEvents()
        if window.dashboard_page.issues.rowCount() == 0:
            raise RuntimeError("Dashboard did not populate")
        target = next(i for i in window.result.hygiene.items if i.code == "SEC003")
        window.register.add(waiver_for(target, "hygiene", justification="Self-check accepted risk", owner="self-check"))
        window._reapply_waivers()
        if not window.result.metadata.get("waived_hygiene") or window.risk_page.table.rowCount() != 1:
            raise RuntimeError("Accepted-risk register did not apply")
        dialog = RuleDetailDialog(window, window.result, window.result.rules[0])
        if "self-check temp" not in dialog.as_text():
            raise RuntimeError("Rule detail view did not build")
        dialog.close()
        # Offline configuration file with object resolution.
        config_xml = (
            "<config version='11.1.0'><devices><entry name='localhost.localdomain'><vsys><entry name='vsys1'>"
            "<address><entry name='a'><ip-netmask>10.0.0.0/24</ip-netmask></entry>"
            "<entry name='b'><ip-netmask>10.0.0.0/25</ip-netmask></entry></address><rulebase><security><rules>"
            + "".join(f"<entry name='{n}'><from><member>t</member></from><to><member>u</member></to><source><member>{src}</member>"
                      f"</source><destination><member>any</member></destination><application><member>ssl</member></application>"
                      f"<service><member>application-default</member></service><action>allow</action></entry>"
                      for n, src in (("wide", "a"), ("narrow", "b")))
            + "</rules></security></rulebase></entry></vsys></entry></devices></config>")
        with tempfile.TemporaryDirectory(prefix="panos-self-check-") as temporary:
            config_path = os.path.join(temporary, "running-config.xml")
            with open(config_path, "w", encoding="utf-8") as stream:
                stream.write(config_xml)
            config_estate = analyze_estate(ConfigXMLReader(config_path), "self-check")
            if [x.shadowed_rule for x in config_estate.scopes[0].result.shadows] != ["narrow"]:
                raise RuntimeError("Object-aware configuration analysis failed")
            folder = export_audit_bundle(result, temporary, pdf=True)
            for name in ("analysis.xlsx", "hygiene.json", "executive_summary.pdf", "results.sarif", "provenance.json"):
                if not (folder / name).is_file():
                    raise RuntimeError(f"Workbook export did not write {name}")
            changes = attach_changes(analyze([sample], source="offline self-check"), str(folder))
            if not changes or not changes["identical_snapshot"]:
                raise RuntimeError("Baseline comparison failed")
            if len(load_report(str(folder)).scopes) != 1:
                raise RuntimeError("Saved report did not reopen")
            estate_folder = export_estate(estate, temporary, pdf=True)
            if not (estate_folder / "index.html").is_file() or not (estate_folder / "02_DG-B" / "report.html").is_file():
                raise RuntimeError("Per-scope export did not complete")
            if not (estate_folder / "executive_summary.pdf").is_file():
                raise RuntimeError("Estate PDF was not written")
            window.demo()
            lab = window.traffic_page
            if not window.review_page.rows or not lab.trace or lab.trace.rule != "allow-svc-group":
                raise RuntimeError("Demo review queue or traffic trace did not populate")
            lab.skip_rule()
            if lab.trace.rule != "allow-443-only" or lab.actual.rule != "allow-svc-group":
                raise RuntimeError("Rule exclusion did not preserve the original result")
            from policy_trace import run_suite
            sample_folder = export_estate(window.estate, temporary)
            if not verify_report(sample_folder).ok:
                raise RuntimeError("Self-test audit could not be verified")
            replay = load_report(sample_folder)
            checks = run_suite([s.result for s in replay.successful], lab.cases)
            if len(checks) != 3 or any(c.status != "pass" for c in checks):
                raise RuntimeError("Saved report traffic replay failed")
            (sample_folder / "review_queue.csv").write_bytes(b"changed")
            if verify_report(sample_folder).ok:
                raise RuntimeError("Verification missed modified evidence")
        with open(output, "w", encoding="utf-8") as stream:
            json.dump({"status": "passed", "version": APP_VERSION,
                       "checks": ["Qt startup", "analysis", "findings view", "scope tabs", "hygiene view",
                                  "connections view", "connection toggle", "dashboard", "accepted-risk register",
                                  "rule detail", "configuration file + objects", "audit export", "executive PDF",
                                  "SARIF", "baseline comparison", "reopen saved report", "per-scope export",
                                  "ssh library", "demo policy", "review queue", "traffic trace", "rule exclusion",
                                  "nested manifests", "saved traffic tests", "modified file detection"]}, stream)
        return 0
    except Exception as exc:
        with open(output, "w", encoding="utf-8") as stream:
            json.dump({"status": "failed", "error": str(exc)}, stream)
        return 1
    finally:
        if window is not None:
            window.close()


# -----------------------------
# Main
# -----------------------------
def _configure_console() -> None:
    """Make console output resilient for frozen windowed builds (cp1252 / no console)."""
    try:
        if sys.stdout is not None:
            sys.stdout.reconfigure(errors="replace")
        if sys.stderr is not None:
            sys.stderr.reconfigure(errors="replace")
    except Exception:
        pass


if __name__ == "__main__":
    _configure_console()
    if len(sys.argv) == 3 and sys.argv[1] == "--self-test":
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        app = QApplication(sys.argv)
        setTheme(Theme.DARK)
        setThemeColor(SIGNAL)
        app.setStyleSheet(APP_QSS)
        raise SystemExit(run_self_test(sys.argv[2]))

    app = QApplication(sys.argv)
    app.setFont(QFont("Segoe UI", 9))
    setTheme(Theme.DARK)
    setThemeColor(SIGNAL)
    app.setStyleSheet(APP_QSS)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())
