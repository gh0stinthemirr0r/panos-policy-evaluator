"""Trace a concrete flow, compare one exclusion and run portable traffic tests."""
from __future__ import annotations

import ipaddress
import json
from dataclasses import asdict
from pathlib import Path

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPointF, QRectF, Qt, QTimer
from PySide6.QtGui import QColor, QGuiApplication, QIntValidator, QPainter, QPen
from PySide6.QtWidgets import (QDialog, QFileDialog, QFrame, QGridLayout, QHBoxLayout, QLabel,
                               QStackedWidget, QTableWidgetItem, QVBoxLayout, QWidget)
from qfluentwidgets import (CheckBox, ComboBox, EditableComboBox, FluentIcon as FIF, LineEdit,
                            MessageBox, PrimaryPushButton, PushButton, ScrollArea, SegmentedWidget,
                            SimpleCardWidget, TableView, TableWidget)

from netspace import SERVICE_PROTOCOLS
from policy_trace import Flow, Scenario, load_suite, rulebases, run_suite, save_suite, trace_flow
from qt_theme import SIGNAL, STATUS_FAIL, STATUS_OK, STATUS_WARN, TEXT_FAINT, TEXT_MUTED, TEXT_PRIMARY, mono_font, ui_font

EXAMPLES = Path(__file__).resolve().parent / "examples"
SAMPLE_CONFIG = EXAMPLES / "firewall_config.xml"
if not SAMPLE_CONFIG.exists():
    SAMPLE_CONFIG = EXAMPLES.parent / "tests" / "fixtures" / "firewall_config.xml"

COLORS = {"possible": STATUS_WARN, "uncertain": STATUS_WARN, "match": SIGNAL, "excluded": SIGNAL,
          "miss": TEXT_FAINT, "disabled": TEXT_FAINT, "pass": STATUS_OK, "fail": STATUS_FAIL, "error": STATUS_FAIL}


def _label(text="", color=TEXT_MUTED, size=13, bold=False, wrap=False):
    label = QLabel()
    label.setTextFormat(Qt.PlainText)
    label.setText(text)
    label.setStyleSheet(f"color:{color}; font-size:{size}px; font-weight:{600 if bold else 400};")
    label.setWordWrap(wrap)
    return label


def _button(row, text, slot, icon=None, primary=False):
    cls = PrimaryPushButton if primary else PushButton
    button = cls(icon, text) if icon else cls(text)
    button.clicked.connect(slot)
    row.addWidget(button)
    return button


def _sample(result, rule):
    """Suggest representative inputs, never a claim that the example will hit this rule."""
    resolver = result.resolver(rule.scope)

    def first(values):
        return next((v for v in values if v != "any"), "")

    def choices(field):
        for token in getattr(rule, field):
            if token == "any":
                continue
            space, _ = resolver.resolve(field, token)
            if space:
                yield space

    addresses = {}
    for field in ("source", "destination"):
        addresses[field] = {}
        if not getattr(rule, "negate_" + field):
            for space in choices(field):
                for family, intervals in space.parts.items():
                    lo, hi = intervals.spans[0]
                    addresses[field].setdefault(family, lo + int(hi - lo > 1))
    src, dst = addresses.values()
    family = next((v for v in (4, 6) if v in src and v in dst), next(iter(src or dst), 4))
    ip = ipaddress.IPv4Address if family == 4 else ipaddress.IPv6Address
    defaults = ("192.0.2.10", "198.51.100.20") if family == 4 else ("2001:db8::10", "2001:db8:1::20")
    service = next(choices("service"), None)
    protocol = sorted(service.parts)[0] if service else "tcp"
    app = next(choices("application"), None)
    return dict(fromzone=first(rule.fromzone),
                tozone=first(rule.fromzone if rule.rule_type == "intrazone" else rule.tozone),
                source=str(ip(src.get(family, defaults[0]))), destination=str(ip(dst.get(family, defaults[1]))),
                protocol=protocol, port=max(1, service.parts[protocol].spans[0][0]) if service else 443,
                application=min(app.names) if app else first(rule.application))


class FlowPath(QWidget):
    """Show the exact probe endpoints and service next to the rule decision."""
    def __init__(self):
        super().__init__()
        self.flow = None
        self.setFixedHeight(53)
        self.hide()

    def show_flow(self, flow):
        self.flow = flow
        self.setAccessibleName(f"{flow.fromzone} {flow.source} to {flow.tozone} {flow.destination}, "
                               f"{flow.protocol}/{flow.port}, {flow.application or 'application unknown'}")
        self.setToolTip(self.accessibleName())
        self.show()
        self.update()

    def paintEvent(self, event):
        if not self.flow:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        flow = self.flow
        width = self.width()
        center = width / 2
        x1, x2 = 7, width - 7
        painter.setPen(QPen(QColor("#63717E"), 1.4))
        painter.drawLine(QPointF(x1, 25), QPointF(x2, 25))
        for y in (21, 29):
            painter.drawLine(QPointF(x2 - 17, y), QPointF(x2 - 11, 25))
        painter.setBrush(QColor("#303338"))
        painter.setPen(QPen(QColor(SIGNAL), 2))
        for x in (x1, center, x2):
            painter.drawEllipse(QPointF(x, 25), 4, 4)
        columns = [(flow.fromzone, flow.source, 0, Qt.AlignLeft),
                   (f"{flow.protocol.upper()} / {flow.port}", flow.application or "App-ID unknown", width/3, Qt.AlignHCenter),
                   (flow.tozone, flow.destination, width*2/3, Qt.AlignRight)]
        for title, text, x, align in columns:
            for y, value, color, font in [(0, title, TEXT_PRIMARY, ui_font(10, True)),
                                          (33, text, TEXT_MUTED, mono_font(9))]:
                painter.setFont(font)
                painter.setPen(QColor(color))
                shown = painter.fontMetrics().elidedText(value, Qt.ElideMiddle, max(12, int(width/3)-12))
                painter.drawText(QRectF(x, y, width/3, 18), align | Qt.AlignVCenter, shown)
        painter.end()


class Steps(QAbstractTableModel):
    columns = ("Order", "Rule", "Action", "Result", "Reason")

    def __init__(self, parent):
        super().__init__(parent)
        self.rows = []

    def reset_rows(self, rows):
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return len(self.columns)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            return self.columns[section]

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return
        step = self.rows[index.row()]
        if role == Qt.DisplayRole:
            return (str(step.position), step.rule, step.action, step.status, step.reason)[index.column()]
        if role == Qt.ToolTipRole:
            return f"#{step.position}   {step.rule}\n{step.reason}"
        if role == Qt.ForegroundRole and index.column() == 3:
            return QColor(COLORS[step.status])


class TrafficPage(QWidget):
    def __init__(self, mw, scope_tabs, style_table, style_scrollbars, background):
        super().__init__(mw)
        self.setObjectName("trafficPage")
        self.mw, self.scope_tabs, self.background = mw, scope_tabs, background
        self.result, self.trace, self.actual = None, None, None
        self.keys, self.cases, self.checks = [], [], []
        self.running = self.dirty = False
        self.fields = {}
        self._estate = None
        outer = QVBoxLayout(self)
        outer.setContentsMargins(26, 18, 26, 16)
        outer.setSpacing(12)
        outer.addWidget(scope_tabs)
        header = QHBoxLayout()
        header.addWidget(_label("Traffic Lab", TEXT_PRIMARY, 24, True))
        self.origin = _label("", TEXT_MUTED, 12, True)
        header.addWidget(self.origin)
        header.addStretch()
        self.segment = SegmentedWidget()
        self.stack = QStackedWidget()
        self.segment.addItem("trace", "Trace flow", lambda: self.switch("trace"))
        self.segment.addItem("suite", "Traffic tests", lambda: self.switch("suite"))
        self.segment.setMinimumWidth(290)
        header.addWidget(self.segment)
        outer.addLayout(header)
        outer.addWidget(self.stack, 1)
        trace = QWidget()
        self.stack.addWidget(trace)
        split = QHBoxLayout(trace)
        split.setContentsMargins(0, 0, 0, 0)
        split.setSpacing(14)
        form = SimpleCardWidget()
        form.setFixedWidth(348)
        left = QVBoxLayout(form)
        left.setContentsMargins(16, 14, 16, 14)
        scroll = ScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setStyleSheet("QScrollArea {background:transparent;border:none;}")
        body = QWidget()
        body.setObjectName("TrafficInputs")
        body.setStyleSheet("#TrafficInputs{background:transparent;}")
        scroll.setWidget(body)
        style_scrollbars(scroll)
        left.addWidget(scroll, 1)
        grid = QGridLayout(body)
        grid.setContentsMargins(0, 0, 8, 2)
        grid.setSpacing(8)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        self.base = ComboBox()
        self.base.currentIndexChanged.connect(self._base_changed)
        grid.addWidget(_label("RULEBASE", SIGNAL, 11, True), 0, 0, 1, 2)
        grid.addWidget(self.base, 1, 0, 1, 2)

        def entry(name, title, placeholder, row, col=0, span=2):
            field = EditableComboBox() if name in ("fromzone", "tozone") else LineEdit()
            field.setPlaceholderText(placeholder)
            field.setMaxLength(512)
            field.textChanged.connect(self.invalidate)
            field.returnPressed.connect(self.run_trace)
            grid.addWidget(_label(title, TEXT_MUTED, 12, True), row, col, 1, span)
            grid.addWidget(field, row+1, col, 1, span)
            self.fields[name] = field

        entry("fromzone", "From zone", "e.g. trust", 2, 0, 1)
        entry("tozone", "To zone", "e.g. dmz", 2, 1, 1)
        entry("source", "Source IP", "IPv4 or IPv6 address", 4)
        entry("destination", "Destination IP", "IPv4 or IPv6 address", 6)
        self.protocol = ComboBox()
        self.protocol.addItems(list(SERVICE_PROTOCOLS))
        self.protocol.currentIndexChanged.connect(self.invalidate)
        grid.addWidget(_label("Protocol", TEXT_MUTED, 12, True), 8, 0)
        grid.addWidget(self.protocol, 9, 0)
        entry("port", "Destination port", "1–65535", 8, 1, 1)
        self.fields["port"].setValidator(QIntValidator(1, 65535, self))
        entry("application", "Application", "Optional App-ID", 10)
        self.more = CheckBox("User, URL and device attributes")
        self.more.toggled.connect(self.invalidate)
        grid.addWidget(self.more, 12, 0, 1, 2)
        for i, (key, label) in enumerate([("source_user", "Source user"), ("url_category", "URL category"),
                                           ("source_device", "Source device"), ("destination_device", "Destination device")]):
            row = 13 + 2*i
            entry(key, label, "Optional", row)
            for widget in (self.fields[key], grid.itemAtPosition(row, 0).widget()):
                widget.hide()
                self.more.toggled.connect(widget.setVisible)
        grid.setRowStretch(22, 1)
        left.addWidget(_label("Blank optional fields stay unknown. Only the selected rulebase is evaluated.",
                              TEXT_MUTED, 12, wrap=True))
        actions = QHBoxLayout()
        self.run_button = _button(actions, "Trace flow", self.run_trace, FIF.PLAY, True)
        _button(actions, "Clear", self.clear_fields)
        left.addLayout(actions)
        split.addWidget(form)
        right = QVBoxLayout()
        right.setSpacing(10)
        split.addLayout(right, 1)
        self.verdict = SimpleCardWidget()
        summary = QVBoxLayout(self.verdict)
        summary.setContentsMargins(18, 14, 18, 14)
        self.outcome = _label("", TEXT_PRIMARY, 22, True, True)
        self.summary = _label(wrap=True)
        self.comparison = _label("", SIGNAL, 13, True, True)
        self.path = FlowPath()
        for part in (self.outcome, self.summary, self.comparison, self.path):
            summary.addWidget(part)
        right.addWidget(self.verdict)
        strip = QHBoxLayout()
        self.count = _label("", TEXT_MUTED, 12, True)
        strip.addWidget(self.count)
        strip.addStretch()
        self.focus = CheckBox("Hide misses")
        self.focus.toggled.connect(self.render)
        strip.addWidget(self.focus)
        self.copy = _button(strip, "Copy JSON", self.copy_trace, FIF.COPY)
        right.addLayout(strip)
        self.table = TableView()
        self.model = Steps(self.table)
        self.table.setModel(self.model)
        style_table(self.table, [70, 188, 96, 100, 230])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.verticalHeader().setDefaultSectionSize(34)
        self.table.selectionModel().selectionChanged.connect(self.selection)
        self.table.doubleClicked.connect(self.open_rule)
        right.addWidget(self.table, 1)
        self.explanation = _label(wrap=True)
        self.explanation.setMinimumHeight(54)
        self.explanation.setTextInteractionFlags(Qt.TextSelectableByMouse)
        right.addWidget(self.explanation)
        tools = QHBoxLayout()
        self.inspect = _button(tools, "Rule 360", self.open_rule, FIF.VIEW)
        self.skip = _button(tools, "Skip selected rule", self.skip_rule)
        self.undo = _button(tools, "Restore", self.run_trace)
        tools.addStretch()
        self.add = _button(tools, "Add test", self.add_case, FIF.ADD)
        right.addLayout(tools)
        self._build_suite(style_table)
        self.switch("trace")
        self.set_result(None)

    def switch(self, mode):
        self.stack.setCurrentIndex(int(mode == "suite"))
        self.segment.setCurrentItem(mode)

    def set_result(self, result):
        if self._estate is not self.mw.estate or (not self.mw.estate and result is not self.result):
            self._estate = self.mw.estate
            self.checks = []
            self.render_suite()
        self.result = result
        self.keys = rulebases(result) if result else []
        demo = self.mw.estate and self.mw.estate.host == "offline-demo"
        self.origin.setText("   OFFLINE DEMO" if demo else ("   SAVED REPORT" if result and
                            result.metadata.get("loaded_from") else ""))
        self.base.blockSignals(True)
        self.base.clear()
        self.base.addItems([f"{scope} / {base}" for scope, base in self.keys])
        self.base.setCurrentIndex(0 if self.keys else -1)
        self.base.blockSignals(False)
        self.base.setEnabled(bool(self.keys))
        self.run_button.setEnabled(bool(self.keys))
        self._base_changed()

    def _base_changed(self, *_):
        key = self.keys[self.base.currentIndex()] if self.keys else None
        for name in ("fromzone", "tozone"):
            field = self.fields[name]
            value = field.text()
            field.clear()
            if key:
                field.addItems(sorted({z for r in self.result.rules if (r.scope, r.location or "local") == key
                                       for z in getattr(r, name) if z != "any"}))
            field.setText(value)
        self.invalidate()

    def clear_fields(self):
        self.fill({})
        self.fields["fromzone"].setFocus()

    def fill(self, values):
        for key, field in self.fields.items():
            field.setText(str(values.get(key, "")))
        self.protocol.setCurrentText(values.get("protocol", "tcp"))
        self.more.setChecked(any(values.get(k) for k in ("source_user", "source_device", "destination_device", "url_category")))
        self.invalidate()

    def prepare_rule(self, rule):
        self.switch("trace")
        self.base.setCurrentIndex(self.keys.index((rule.scope, rule.location or "local")))
        self.fill(_sample(self.result, rule))
        self.summary.setText(f"Suggested inputs for #{rule.position} {rule.name}. Check both zones, IPs and service before tracing.")
        self.fields["source"].setFocus()

    def invalidate(self, *_):
        self.trace = self.actual = None
        self.path.hide()
        self.summary.show()
        self.outcome.setText("Ready to trace" if self.keys else "No rules loaded")
        self.summary.setText("Trace a flow to see the first matching rule. Select a step to compare the result without it."
                             if self.keys else "Run an analysis, try the offline demo or open a saved report.")
        self.comparison.hide()
        self.render()

    def run_trace(self, _checked=False, *, exclude=""):
        if not self.keys:
            return
        try:
            values = {k: field.text().strip() for k, field in self.fields.items()}
            if not self.more.isChecked():
                for key in ("source_user", "source_device", "destination_device", "url_category"):
                    values.pop(key)
            if not values["port"].isdecimal():
                raise ValueError("Enter a destination port from 1 to 65535.")
            values["port"] = int(values["port"])
            flow = Flow(**values, protocol=self.protocol.currentText())
            key = self.keys[self.base.currentIndex()]
            actual = trace_flow(self.result, flow, *key)
            trace = trace_flow(self.result, flow, *key, exclude=exclude) if exclude else actual
        except ValueError as exc:
            self.invalidate()
            self.outcome.setText("Check the flow")
            self.summary.setText(str(exc))
            return
        self.trace, self.actual = trace, actual
        status = trace.action.upper() if trace.action else {"uncertain": "Uncertain", "no-match": "No match"}[trace.status]
        color = STATUS_WARN if trace.status == "uncertain" else STATUS_OK if trace.action == "allow" else (
            STATUS_FAIL if trace.action else TEXT_MUTED)
        self.outcome.setText(f"{status}  ·  #{trace.position}  {trace.rule}" if trace.rule else status)
        self.outcome.setStyleSheet(f"color:{color};font-weight:600;font-size:22px")
        self.summary.setVisible(not trace.rule)
        self.summary.setText(trace.summary)
        self.path.show_flow(trace.flow)
        self.comparison.setVisible(bool(exclude))
        if exclude:
            self.comparison.setText(f"Simulation without {exclude}   ·   Original result   {actual.summary}")
        self.render()

    def render(self, *_):
        trace = self.trace
        steps = [s for s in trace.steps if not self.focus.isChecked() or s.status not in ("miss", "disabled")] if trace else []
        self.model.reset_rows(steps)
        self.count.setText(f"{len(steps)} / {len(trace.steps)} steps" if trace else "RULE ORDER")
        self.copy.setEnabled(bool(trace))
        self.undo.setVisible(bool(trace and trace.exclude))
        self.add.setEnabled(bool(trace and not trace.exclude and not self.running))
        if not trace:
            self.outcome.setStyleSheet(f"color:{TEXT_PRIMARY};font-weight:600;font-size:22px")
        if steps:
            row = next((i for i, s in enumerate(steps) if s.status in ("match", "possible")), len(steps)-1)
            self.table.selectRow(row)
            QTimer.singleShot(0, self, self._show_current_row)
        self.selection()

    def _show_current_row(self):
        index = self.table.currentIndex()
        if index.isValid():
            self.table.scrollTo(index, TableView.PositionAtCenter)

    def selected(self):
        rows = self.table.selectionModel().selectedRows()
        return self.model.rows[rows[0].row()] if rows and rows[0].row() < len(self.model.rows) else None

    def selection(self, *_):
        step = self.selected()
        self.inspect.setEnabled(bool(step))
        self.skip.setEnabled(bool(step and step.status not in ("disabled", "excluded", "miss")))
        self.explanation.setText(step.reason if step else "This trace excludes inherited and default policy. No packets are sent.")

    def skip_rule(self):
        if step := self.selected():
            self.run_trace(exclude=step.rule)

    def open_rule(self, *_):
        if step := self.selected():
            self.mw.open_rule(f"{self.trace.scope}/{self.trace.rulebase}", step.rule)

    def copy_trace(self):
        if self.trace:
            payload = {"trace": asdict(self.trace), "source": self.result.metadata["source"],
                       "snapshot_sha256": self.result.metadata.get("snapshot_sha256")}
            if self.trace.exclude:
                payload["original"] = asdict(self.actual)
            QGuiApplication.clipboard().setText(json.dumps(payload, indent=2, ensure_ascii=False))
            self.mw.notify("success", "Trace copied", "Flow and rule evidence copied as JSON.", 2000)

    def _build_suite(self, style_table):
        suite = QWidget()
        self.stack.addWidget(suite)
        column = QVBoxLayout(suite)
        column.setContentsMargins(0, 0, 0, 0)
        column.setSpacing(12)
        tools = QHBoxLayout()
        self.run_tests = _button(tools, "Run all tests", self.evaluate, FIF.PLAY, True)
        self.new = _button(tools, "New suite", self.new_suite)
        self.load = _button(tools, "Open JSON…", self.load_cases, FIF.FOLDER)
        self.save = _button(tools, "Save as…", self.save_cases, FIF.SAVE)
        tools.addStretch()
        self.open_case = _button(tools, "Trace case", self.trace_selected, FIF.VIEW)
        self.remove = _button(tools, "Remove case", self.remove_case, FIF.DELETE)
        column.addLayout(tools)
        self.test_count = _label("", TEXT_PRIMARY, 17, True, True)
        column.addWidget(self.test_count)
        column.addWidget(_label("Tests use all loaded scopes. An uncertain outcome never passes. Add cases from a trace or open a suite from disk.",
                                wrap=True))
        self.tests = TableWidget()
        self.tests.setColumnCount(6)
        self.tests.setHorizontalHeaderLabels(["Result", "Test", "Scope", "Expected", "Observed", "Evidence"])
        style_table(self.tests, [108, 236, 152, 185, 185, 240])
        self.tests.horizontalHeader().setStretchLastSection(True)
        self.tests.verticalHeader().setDefaultSectionSize(38)
        self.tests.itemDoubleClicked.connect(self.trace_selected)
        self.tests.itemSelectionChanged.connect(self._case_selected)
        column.addWidget(self.tests, 1)
        self.case_note = _label("", TEXT_MUTED, 14, wrap=True)
        self.case_note.setMinimumHeight(76)
        self.case_note.setTextInteractionFlags(Qt.TextSelectableByMouse)
        column.addWidget(self.case_note)

    def _case_selected(self):
        i = self.tests.currentRow()
        valid = 0 <= i < len(self.cases)
        self.open_case.setEnabled(valid and not self.running)
        self.remove.setEnabled(valid and not self.running)
        if not valid:
            self.case_note.clear()
            return
        case = self.cases[i]
        f = case.flow
        detail = self.checks[i].reason if i < len(self.checks) else "Run tests to evaluate this case."
        self.case_note.setText(f"{f.fromzone}   {f.source}   →   {f.tozone}   {f.destination}     {f.protocol}/{f.port}"
                               f"     {f.application or 'App-ID unknown'}\n{detail}")

    def render_suite(self):
        self.tests.setRowCount(0)
        self.tests.setRowCount(len(self.cases))
        for row, case in enumerate(self.cases):
            check = self.checks[row] if self.checks else None
            status = check.status if check else "pending"
            expected = " · ".join(filter(None, [case.expect_action, case.expect_rule]))
            observed = " · ".join(filter(None, [check.action, check.rule])) if check else ""
            for col, text in enumerate([status.upper(), case.name, f"{case.scope}/{case.rulebase}",
                                        expected, observed or "—", check.reason if check else "—"]):
                item = QTableWidgetItem(text)
                item.setToolTip(text)
                if not col:
                    item.setForeground(QColor(COLORS.get(status, TEXT_FAINT)))
                    item.setFont(mono_font(9, True))
                self.tests.setItem(row, col, item)
        counts = [f"{len(self.cases)} tests"]
        if self.running:
            counts.append("Running…")
        elif self.checks:
            for key, label in [("pass", "passed"), ("fail", "failed"), ("uncertain", "uncertain"), ("error", "errors")]:
                counts.append(f"{sum(check.status == key for check in self.checks)} {label}")
        if self.dirty:
            counts.append("Unsaved changes")
        self.test_count.setText("    ·    ".join(counts))
        self.load.setEnabled(not self.running)
        self.new.setEnabled(bool(self.cases and not self.running))
        self.run_tests.setEnabled(bool(self.cases and self.mw._all_results() and not self.running))
        self.save.setEnabled(bool(self.cases))
        self.add.setEnabled(bool(self.trace and not self.trace.exclude and not self.running))
        if self.cases:
            self.tests.selectRow(0)
        self._case_selected()

    def add_case(self):
        t = self.trace
        if not t or t.exclude or self.running:
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("Add traffic test")
        dialog.setMinimumWidth(440)
        form = QVBoxLayout(dialog)
        form.setContentsMargins(20, 18, 20, 18)
        form.setSpacing(10)
        form.addWidget(_label(f"{t.scope}/{t.rulebase}    ·    {t.flow.protocol}/{t.flow.port}", SIGNAL, 15, True))
        name, expected, rule = LineEdit(), ComboBox(), LineEdit()
        name.setText(f"{t.flow.fromzone} to {t.flow.tozone} {t.flow.protocol}/{t.flow.port}")
        expected.addItems(["Choose action", "allow", "deny", "drop", "reset-client", "reset-server", "reset-both", "no-match"])
        expected.setCurrentText(t.action or ("no-match" if t.status == "no-match" else "Choose action"))
        rule.setText(t.rule)
        rule.setPlaceholderText("Optional exact rule name")
        for title, widget in [("Test name", name), ("Expected action", expected), ("Expected rule", rule)]:
            form.addWidget(_label(title))
            form.addWidget(widget)
        error = _label("", STATUS_FAIL, wrap=True)
        form.addWidget(error)

        def submit():
            try:
                case = Scenario(name.text().strip(), t.scope, t.rulebase, t.flow, expected.currentText(), rule.text().strip())
                if any(c.name == case.name for c in self.cases):
                    raise ValueError("This test name is already in use.")
                if len(self.cases) >= 1000:
                    raise ValueError("The current suite already contains 1,000 tests.")
            except ValueError as exc:
                error.setText(str(exc))
                return
            self.cases.append(case)
            self.checks, self.dirty = [], True
            dialog.accept()

        row = QHBoxLayout()
        row.addStretch()
        _button(row, "Cancel", dialog.reject)
        _button(row, "Add test", submit, primary=True)
        form.addLayout(row)
        name.selectAll()
        if dialog.exec():
            self.render_suite()
            self.tests.selectRow(len(self.cases)-1)
            self.switch("suite")

    def discard_changes(self):
        if not self.dirty:
            return True
        box = MessageBox("Discard unsaved traffic tests?", "Save the suite as JSON to keep changes.", self.mw)
        box.yesButton.setText("Discard")
        return bool(box.exec())

    def load_cases(self):
        file, _ = QFileDialog.getOpenFileName(self, "Open traffic tests", "", "Traffic tests (*.json)")
        if not file:
            return
        try:
            cases = load_suite(file)
        except (OSError, ValueError) as exc:
            self.mw.notify("error", "Could not open tests", str(exc))
            return
        if self.discard_changes():
            self.cases, self.checks, self.dirty = cases, [], False
            self.render_suite()

    def new_suite(self):
        if self.discard_changes():
            self.cases, self.checks, self.dirty = [], [], False
            self.render_suite()

    def save_cases(self):
        file, _ = QFileDialog.getSaveFileName(self, "Save traffic tests", "traffic-tests.json", "Traffic tests (*.json)")
        if file:
            try:
                save_suite(file, self.cases)
            except (OSError, ValueError) as exc:
                self.mw.notify("error", "Could not save tests", str(exc))
                return
            self.dirty = False
            self.render_suite()
            self.mw.notify("success", "Traffic tests saved", file, 3000)

    def remove_case(self):
        index = self.tests.currentRow()
        if 0 <= index < len(self.cases) and not self.running:
            self.cases.pop(index)
            self.checks = []
            self.dirty = bool(self.cases)
            self.render_suite()

    def evaluate(self):
        if self.running or not self.cases:
            return
        results, cases = self.mw._all_results(), list(self.cases)
        self.running, self.checks = True, []
        self.render_suite()

        def done(checks):
            self.running = False
            if cases == self.cases and [id(r) for r in results] == [id(r) for r in self.mw._all_results()]:
                self.checks = checks
            self.render_suite()

        def failed(message):
            done([])
            self.mw.notify("error", "Traffic tests failed", message)
        self.background(self.mw, lambda: run_suite(results, cases), done, failed)

    def trace_selected(self, *_):
        row = self.tests.currentRow()
        if 0 <= row < len(self.cases):
            self.show_case(self.cases[row])

    def show_case(self, case):
        key = (case.scope, case.rulebase)
        candidates = [r for r in self.mw._all_results() if key in rulebases(r)]
        if len(candidates) != 1:
            self.mw.notify("warning", "Cannot trace case", f"Expected one loaded rulebase for {case.scope}/{case.rulebase}.")
            return
        if self.mw.estate and self.result is not candidates[0]:
            self.mw.select_scope(next(i for i, s in enumerate(self.mw.estate.scopes) if s.result is candidates[0]))
        self.base.setCurrentIndex(self.keys.index(key))
        self.fill(asdict(case.flow))
        self.switch("trace")
        self.run_trace()
