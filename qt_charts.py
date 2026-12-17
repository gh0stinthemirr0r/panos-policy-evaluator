"""Lightweight painted charts for the dashboard: score ring, labelled bars and a severity distribution.

Painted with QPainter (no QtCharts dependency) in the app's dark instrument style. Bars and
severity segments are clickable and emit the label they represent, so the dashboard can drill down.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Sequence, Tuple

from PySide6.QtCore import QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import QSizePolicy, QWidget

from qt_theme import (HAIRLINE, SEVERITY_COLORS, SEVERITY_ORDER, TEXT_FAINT, TEXT_MUTED, TRACK, mono_font,
                      score_color, ui_font)


class ScoreRing(QWidget):
    """Circular 0–100 gauge with the score and grade in the centre."""

    def __init__(self, parent=None, diameter: int = 156):
        super().__init__(parent)
        self._diameter = diameter
        self._score: Optional[float] = None
        self._grade = ""
        self._caption = "HYGIENE"
        self._secondary = ""
        self.setMinimumSize(diameter + 8, diameter + 8)
        self.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)

    def sizeHint(self) -> QSize:
        return QSize(self._diameter + 8, self._diameter + 8)

    def set_score(self, score: Optional[float], grade: str = "", caption: str = "HYGIENE", secondary: str = ""):
        self._score, self._grade, self._caption, self._secondary = score, grade, caption, secondary
        self.setToolTip("No score yet" if score is None else f"{caption.title()} {score:.1f} ({grade})"
                        + (f" · {secondary}" if secondary else ""))
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        thickness = 11
        side = min(self.width(), self.height()) - thickness - 4
        rect = QRectF((self.width() - side) / 2, (self.height() - side) / 2, side, side)
        painter.setPen(QPen(QColor(TRACK), thickness, Qt.SolidLine, Qt.FlatCap))
        painter.drawArc(rect, 0, 360 * 16)
        color = QColor(score_color(self._score))
        if self._score is not None:
            painter.setPen(QPen(color, thickness, Qt.SolidLine, Qt.RoundCap))
            painter.drawArc(rect, 90 * 16, int(-max(0.0, min(100.0, self._score)) / 100 * 360 * 16))
        painter.setPen(color if self._score is not None else QColor(TEXT_FAINT))
        painter.setFont(mono_font(22, bold=True))
        value = "—" if self._score is None else f"{self._score:.0f}"
        painter.drawText(QRectF(rect.x(), rect.y() + side * 0.20, side, side * 0.34), Qt.AlignCenter, value)
        painter.setFont(mono_font(12, bold=True))
        painter.drawText(QRectF(rect.x(), rect.y() + side * 0.52, side, side * 0.16), Qt.AlignCenter, self._grade)
        painter.setPen(QColor(TEXT_FAINT))
        caption = ui_font(7)
        caption.setLetterSpacing(QFont.AbsoluteSpacing, 1.4)
        painter.setFont(caption)
        painter.drawText(QRectF(rect.x(), rect.y() + side * 0.68, side, side * 0.12), Qt.AlignCenter, self._caption)
        if self._secondary:
            painter.setPen(QColor(TEXT_MUTED))
            painter.setFont(ui_font(7))
            painter.drawText(QRectF(rect.x(), rect.y() + side * 0.79, side, side * 0.12), Qt.AlignCenter, self._secondary)
        painter.end()


class BarList(QWidget):
    """Rows of label · bar · value. Values are 0–100 scores (maximum=100) or counts (maximum computed)."""

    clicked = Signal(str)
    ROW = 26

    def __init__(self, parent=None, label_width: int = 120, maximum: Optional[float] = 100.0):
        super().__init__(parent)
        self._rows: List[Tuple[str, Optional[float], str, str]] = []
        self._label_width = label_width
        self._maximum = maximum
        self._hover = -1
        self.setMouseTracking(True)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

    def set_rows(self, rows: Sequence[Tuple[str, Optional[float], Optional[str], Optional[str]]]):
        """(label, value, colour or None for score colouring, value text or None)."""
        self._rows = [(label, value, color or score_color(value),
                       text if text is not None else ("N/A" if value is None else f"{value:.0f}"))
                      for label, value, color, text in rows]
        self.setFixedHeight(max(self.ROW, self.ROW * len(self._rows)))
        self.update()

    def _row_at(self, y: float) -> int:
        index = int(y // self.ROW)
        return index if 0 <= index < len(self._rows) else -1

    def mouseMoveEvent(self, event):
        row = self._row_at(event.position().y())
        if row != self._hover:
            self._hover = row
            self.setCursor(Qt.PointingHandCursor if row >= 0 else Qt.ArrowCursor)
            self.update()

    def leaveEvent(self, event):
        self._hover = -1
        self.update()

    def mouseReleaseEvent(self, event):
        row = self._row_at(event.position().y())
        if row >= 0 and event.button() == Qt.LeftButton:
            self.clicked.emit(self._rows[row][0])

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        values = [v for _, v, _, _ in self._rows if v is not None]
        maximum = self._maximum or (max(values) if values else 1) or 1
        value_width = 64
        bar_x = self._label_width
        bar_width = max(10, self.width() - bar_x - value_width - 8)
        for index, (label, value, color, text) in enumerate(self._rows):
            top = index * self.ROW
            if index == self._hover:
                painter.fillRect(0, top, self.width(), self.ROW, QColor(255, 158, 64, 18))
            painter.setPen(QColor(TEXT_MUTED))
            painter.setFont(ui_font(9))
            painter.drawText(QRectF(0, top, self._label_width - 8, self.ROW), Qt.AlignVCenter | Qt.AlignLeft, label)
            track = QRectF(bar_x, top + self.ROW / 2 - 4, bar_width, 8)
            painter.setPen(Qt.NoPen)
            painter.setBrush(QColor(TRACK))
            painter.drawRoundedRect(track, 4, 4)
            if value:
                fill = QRectF(track.x(), track.y(), track.width() * max(0.0, min(1.0, value / maximum)), track.height())
                painter.setBrush(QColor(color))
                painter.drawRoundedRect(fill, 4, 4)
            painter.setPen(QColor(color if value is not None else TEXT_FAINT))
            painter.setFont(mono_font(9, bold=True))
            painter.drawText(QRectF(bar_x + bar_width + 8, top, value_width, self.ROW), Qt.AlignVCenter | Qt.AlignLeft, text)
        painter.end()


class SeverityBar(QWidget):
    """Stacked severity distribution with a legend; clicking a segment or legend entry emits the severity."""

    clicked = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._counts: Dict[str, int] = {}
        self._segments: List[Tuple[QRectF, str]] = []
        self.setMinimumHeight(46)
        self.setMouseTracking(True)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

    def set_counts(self, counts: Dict[str, int]):
        self._counts = {s: int(counts.get(s, 0) or 0) for s in SEVERITY_ORDER}
        total = sum(self._counts.values())
        self.setToolTip(" · ".join(f"{s} {c}" for s, c in self._counts.items() if c) or "No items")
        self._total = total
        self.update()

    def _hit(self, point) -> Optional[str]:
        for rect, severity in self._segments:
            if rect.contains(point):
                return severity
        return None

    def mouseMoveEvent(self, event):
        self.setCursor(Qt.PointingHandCursor if self._hit(event.position()) else Qt.ArrowCursor)

    def mouseReleaseEvent(self, event):
        severity = self._hit(event.position())
        if severity and event.button() == Qt.LeftButton:
            self.clicked.emit(severity)

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        self._segments = []
        total = sum(self._counts.values())
        track = QRectF(0, 4, self.width(), 12)
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(TRACK))
        painter.drawRoundedRect(track, 6, 6)
        x = 0.0
        if total:
            painter.setClipRect(track)
            for severity in SEVERITY_ORDER:
                count = self._counts.get(severity, 0)
                if not count:
                    continue
                width = track.width() * count / total
                rect = QRectF(x, track.y(), width, track.height())
                painter.setBrush(QColor(SEVERITY_COLORS[severity]))
                painter.drawRect(rect)
                self._segments.append((rect, severity))
                x += width
            painter.setClipping(False)
        painter.setPen(QPen(QColor(HAIRLINE), 1))
        painter.setBrush(Qt.NoBrush)
        painter.drawRoundedRect(track, 6, 6)
        x = 0.0
        painter.setFont(ui_font(8))
        for severity in SEVERITY_ORDER:
            count = self._counts.get(severity, 0)
            if not count:
                continue
            painter.setPen(Qt.NoPen)
            painter.setBrush(QColor(SEVERITY_COLORS[severity]))
            painter.drawRoundedRect(QRectF(x, 26, 9, 9), 2, 2)
            label = f"{severity} {count}"
            painter.setPen(QColor(TEXT_MUTED))
            width = painter.fontMetrics().horizontalAdvance(label)
            painter.drawText(QRectF(x + 13, 21, width + 4, 18), Qt.AlignVCenter | Qt.AlignLeft, label)
            self._segments.append((QRectF(x, 21, width + 17, 18), severity))
            x += width + 30
        if not total:
            painter.setPen(QColor(TEXT_FAINT))
            painter.drawText(QRectF(0, 21, self.width(), 18), Qt.AlignVCenter | Qt.AlignLeft, "No items")
        painter.end()
