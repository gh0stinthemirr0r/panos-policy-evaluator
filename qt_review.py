"""Rule review workflow. All analysis and exports use the same queue ordering."""
from __future__ import annotations

from html import escape
from pathlib import Path

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt, QTimer
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import QApplication, QFileDialog, QHBoxLayout, QLabel, QSplitter, QVBoxLayout, QWidget
from qfluentwidgets import (
    CaptionLabel, ComboBox, FluentIcon as FIF, PrimaryPushButton, PushButton,
    SearchLineEdit, SimpleCardWidget, StrongBodyLabel, TableView, TextBrowser,
)

from qt_theme import (SEVERITY_COLORS, SEVERITY_ORDER, SEVERITY_RANK, SIGNAL, STATUS_INFO,
                      TEXT_MUTED, TEXT_PRIMARY, mono_font)
from review_queue import has_comparison, review_rows, review_ticket, write_review_csv


_COLUMNS = (
    ("rank", "Rank", 76), ("severity", "Severity", 100), ("rule", "Rule", 180),
    ("active", "Active", 82), ("new", "New", 70), ("hits", "Hits", 92),
    ("scope", "Scope", 120), ("top_issue", "Top issue", 110),
)
_FILTERS = {
    "All rules": lambda r: True,
    "New since baseline": lambda r: r["new"],
    "Zero hits": lambda r: r["hits"] == 0,
    "Unknown usage": lambda r: r["hits"] is None,
    "Partly accepted": lambda r: r["accepted"],
    "Disabled": lambda r: r["disabled"],
}


class _QueueModel(QAbstractTableModel):
    """Keep one dict per rule, formatting cells only as they scroll into view."""

    def __init__(self, parent):
        super().__init__(parent)
        self.rows = []
        self._normal = mono_font(9)
        self._bold = mono_font(9, bold=True)

    def set_rows(self, rows):
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(_COLUMNS)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            return _COLUMNS[section][1]
        return None

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        key = _COLUMNS[index.column()][0]
        value = self.rows[index.row()][key]
        if role == Qt.DisplayRole:
            if value is None:
                return "—"
            return f"{value:,}" if isinstance(value, int) else value
        if role == Qt.FontRole:
            return self._bold if key in ("severity", "rank") else self._normal
        if role == Qt.ForegroundRole:
            if key == "severity":
                return QBrush(QColor(SEVERITY_COLORS.get(value, TEXT_MUTED)))
            if key == "new" and value:
                return QBrush(QColor(STATUS_INFO))
            if value is None or key in ("rank", "scope"):
                return QBrush(QColor(TEXT_MUTED))
        if role == Qt.TextAlignmentRole and key in ("rank", "new", "active", "hits"):
            return Qt.AlignCenter
        if role == Qt.ToolTipRole and key in ("rule", "scope", "top_issue"):
            return f"<span>{escape(value)}</span>"
        return None


def _details(row):
    """Render a single ticket preview. Everything from a policy or audit is plain text."""
    def group(title, lines):
        return (f"<p style='color:{SIGNAL}'><b>{title}</b></p>"
                + "".join(f"<p style='margin:4px 0;color:{TEXT_MUTED}'>{line}</p>" for line in lines))

    usage = "unknown usage" if row["hits"] is None else f"{row['hits']:,} observed hits"
    state = "disabled" if row["disabled"] else "enabled"
    info = [row["scope"], f"position {row['position']}", row["action"], state, usage]
    if row["last_hit"]:
        info.append(f"last hit {row['last_hit']}")
    if row["tags"]:
        info.append(row["tags"])
    if row["accepted"]:
        info.append(f"{row['accepted']} accepted ({row['waiver_ids']})")
    color = SEVERITY_COLORS.get(row["severity"], TEXT_MUTED)
    title = (f"<span style='color:{color}'><b>{escape(row['severity'])}</b></span>"
             f"<span style='color:{TEXT_PRIMARY}'> &nbsp; {escape(row['rule'])}"
             f" &nbsp; · &nbsp; {escape(row['top_issue'])}</span>")
    summary = f"<p style='color:{TEXT_MUTED}'>{escape(' · '.join(info))}</p>"
    steps = [f"{n}. {escape(step)}" for n, step in enumerate(row["next_steps"].splitlines(), 1)]
    active = [escape(issue) for issue in row["issues"].splitlines()]
    evidence = [escape(detail) for detail in row["evidence"].splitlines()]
    return (title + summary + group("REVIEW STEPS", steps) +
            group(f"ACTIVE ITEMS · {row['active']}", active) + group("EVIDENCE", evidence))


class ReviewPage(QWidget):
    """A queue within the active scope, with local filters and no device operations."""

    def __init__(self, mw, scope_tabs, style_table, style_scrollbars):
        super().__init__(mw)
        self.setObjectName("reviewPage")
        self.mw, self.scope_tabs = mw, scope_tabs
        self.result = None
        self.rows = []
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 20, 28, 20)
        layout.setSpacing(12)
        layout.addWidget(self.scope_tabs)

        heading = QHBoxLayout()
        title = StrongBodyLabel("Review queue")
        title.setStyleSheet(f"font-size: 18px; color:{TEXT_PRIMARY};")
        heading.addWidget(title)
        heading.addStretch(1)
        self.count_label = CaptionLabel()
        self.count_label.setFont(mono_font())
        heading.addWidget(self.count_label)
        layout.addLayout(heading)
        self.hint = QLabel()
        self.hint.setObjectName("StatusLabel")
        self.hint.setWordWrap(True)
        layout.addWidget(self.hint)

        toolbar = SimpleCardWidget()
        bar = QHBoxLayout(toolbar)
        bar.setContentsMargins(14, 10, 14, 10)
        bar.setSpacing(10)
        self.search = SearchLineEdit()
        self.search.setPlaceholderText("Search rules, tags, evidence or IDs…")
        self.search.setAccessibleName("Search the review queue")
        self._timer = QTimer(self, singleShot=True, interval=120)
        self._timer.timeout.connect(self.apply_filters)
        self.search.textChanged.connect(lambda _: self._timer.start())
        bar.addWidget(self.search, 1)
        self.severity_combo = ComboBox()
        self.severity_combo.addItems(["All severities", "Critical or high", *SEVERITY_ORDER])
        self.severity_combo.setToolTip("Highest active severity on the rule")
        self.severity_combo.currentIndexChanged.connect(self.apply_filters)
        bar.addWidget(self.severity_combo)
        self.filter_combo = ComboBox()
        self.filter_combo.addItems(list(_FILTERS))
        self.filter_combo.currentIndexChanged.connect(self.apply_filters)
        bar.addWidget(self.filter_combo)
        self.export_button = PushButton(FIF.SAVE, "Export CSV…")
        self.export_button.setToolTip("Save only the displayed rules, preserving their original ranks")
        self.export_button.clicked.connect(self.export_csv)
        bar.addWidget(self.export_button)
        layout.addWidget(toolbar)

        splitter = QSplitter(Qt.Vertical)
        splitter.setChildrenCollapsible(False)
        self.table = TableView()
        self.table.setAccessibleName("Ranked rules")
        self.model = _QueueModel(self)
        self.table.setModel(self.model)
        style_table(self.table, [width for _, _, width in _COLUMNS])
        self.table.setWordWrap(False)
        self.table.selectionModel().selectionChanged.connect(self._selection_changed)
        self.table.activated.connect(self.open_rule)
        header = self.table.horizontalHeader()
        header.setFixedHeight(36)
        header.setStretchLastSection(True)
        header.setSectionsClickable(True)
        header.setSortIndicator(0, Qt.AscendingOrder)
        header.setSortIndicatorShown(True)
        header.sortIndicatorChanged.connect(self.apply_filters)
        splitter.addWidget(self.table)

        card = SimpleCardWidget()
        detail_layout = QVBoxLayout(card)
        detail_layout.setContentsMargins(14, 10, 14, 14)
        detail_layout.setSpacing(8)
        actions = QHBoxLayout()
        self.rank_label = CaptionLabel()
        self.rank_label.setTextFormat(Qt.PlainText)
        self.rank_label.setStyleSheet(f"color:{TEXT_MUTED}; letter-spacing:1px;")
        actions.addWidget(self.rank_label, 1)
        self.open_button = PushButton(FIF.VIEW, "Rule 360")
        self.open_button.clicked.connect(self.open_rule)
        actions.addWidget(self.open_button)
        self.copy_button = PrimaryPushButton(FIF.COPY, "Copy ticket")
        self.copy_button.clicked.connect(self.copy_ticket)
        self.copy_button.setToolTip("Copy review steps, evidence, usage and audit references as plain text")
        actions.addWidget(self.copy_button)
        detail_layout.addLayout(actions)
        self.detail = TextBrowser()
        self.detail.setObjectName("DetailPane")
        self.detail.setMinimumHeight(122)
        self.detail.setOpenLinks(False)
        self.detail.setFont(mono_font())
        style_scrollbars(self.detail)
        detail_layout.addWidget(self.detail)
        splitter.addWidget(card)
        splitter.setSizes([380, 260])
        layout.addWidget(splitter, 1)
        self.set_result(None)

    def set_result(self, result):
        self.result = result
        self.rows = review_rows(result) if result is not None else []
        compared = result is not None and has_comparison(result)
        self.table.setColumnHidden(4, not compared)
        if not compared and self.table.horizontalHeader().sortIndicatorSection() == 4:
            self.table.horizontalHeader().setSortIndicator(0, Qt.AscendingOrder)
        self.filter_combo.setItemEnabled(1, compared)
        if not compared and self.filter_combo.currentIndex() == 1:
            self.filter_combo.setCurrentIndex(0)
        if compared:
            self.hint.setText("Ranked by highest active severity, then new items at that severity, then item counts. "
                              "Accepted items are excluded.")
        else:
            baseline = ("The baseline source differs." if result and result.changes
                        else "Compare a baseline in Changes to identify new items.")
            self.hint.setText("Ranked by highest active severity and item counts. " + baseline)
        self.apply_filters()

    def apply_filters(self):
        self._timer.stop()
        selected = self._selected()
        severity = self.severity_combo.currentText()
        keep = _FILTERS[self.filter_combo.currentText()]
        terms = self.search.text().casefold().split()
        displayed = []
        for row in self.rows:
            if severity == "Critical or high":
                if row["severity"] not in ("Critical", "High"):
                    continue
            elif severity != "All severities" and severity != row["severity"]:
                continue
            if not keep(row):
                continue
            if terms:
                text = " ".join(str(v) for v in row.values() if v is not None).casefold()
                if not all(term in text for term in terms):
                    continue
            displayed.append(row)
        header = self.table.horizontalHeader()
        key = _COLUMNS[header.sortIndicatorSection()][0]

        def sort_value(row):
            value = row[key]
            if key == "severity":
                return SEVERITY_RANK.get(value, 99)
            if isinstance(value, str):
                return value.casefold()
            return -1 if value is None else value

        displayed.sort(key=sort_value, reverse=header.sortIndicatorOrder() == Qt.DescendingOrder)
        self.model.set_rows(displayed)
        if displayed:
            index = next((i for i, row in enumerate(displayed) if row is selected), 0)
            self.table.selectRow(index)
        else:
            self._selection_changed()
        self.export_button.setEnabled(bool(displayed))
        urgent = sum(r["severity"] in ("Critical", "High") for r in displayed)
        active = sum(r["active"] for r in displayed)
        self.count_label.setText(f"{len(displayed):,} / {len(self.rows):,} rules   ·   {urgent:,} critical or high"
                                 f"   ·   {active:,} active items")

    def _selected(self):
        indexes = self.table.selectionModel().selectedRows()
        return self.model.rows[indexes[0].row()] if indexes else None

    def _selection_changed(self):
        row = self._selected()
        self.open_button.setEnabled(bool(row))
        self.copy_button.setEnabled(bool(row))
        if row:
            new = f" ({row['new_at_severity']} NEW)" if row["new_at_severity"] is not None else ""
            self.rank_label.setText(f"RANK {row['rank']}   ·   {row['at_severity']} {row['severity'].upper()}{new}")
            self.detail.setHtml(_details(row))
            return
        self.rank_label.setText("REVIEW STEPS & EVIDENCE")
        if self.result is None:
            self.detail.setPlainText("Run an analysis or open a saved report to build a review queue.")
        elif not self.rows:
            self.detail.setPlainText("No active findings or hygiene items in this scope.")
        else:
            self.detail.setPlainText("No rule selected. Check your filters or select a row to review its evidence.")

    def open_rule(self):
        row = self._selected()
        if row:
            self.mw.open_rule(row["scope"], row["rule"])

    def copy_ticket(self):
        row = self._selected()
        if row:
            QApplication.clipboard().setText(review_ticket(row, self.result.metadata))
            self.mw.notify("success", "Ticket copied", "Review steps and evidence copied to the clipboard.", 2500)

    def export_csv(self):
        if self._timer.isActive():
            self.apply_filters()
        if not self.model.rows:
            return
        destination = Path(self.mw.output_dir or ".") / "review_queue.csv"
        path, _ = QFileDialog.getSaveFileName(self, "Export displayed rules", str(destination), "CSV (*.csv)")
        if not path:
            return
        try:
            write_review_csv(self.result, path, rows=self.model.rows)
        except OSError as exc:
            self.mw.notify("error", "CSV export failed", str(exc), 6000)
        else:
            self.mw.notify("success", "Review queue exported", f"{len(self.model.rows)} rules saved.", 3000)
