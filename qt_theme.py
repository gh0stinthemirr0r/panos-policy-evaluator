"""Design tokens for the desktop app — the "measurement instrument" dark system shared by every Qt module."""
from __future__ import annotations

from typing import Optional

from PySide6.QtGui import QFont

SIGNAL = "#FF9E40"            # warm signal accent (actions, focus, active states)
BG_DEEP = "#0A0B0D"           # near-black application backdrop
PANEL = "#121316"             # raised data surface
PANEL_SUNKEN = "#0D0E11"      # sunken reading surface (detail panes)
HAIRLINE = "#262A31"          # 1px borders, gridlines
TRACK = "#1C1E23"             # empty chart track
TEXT_PRIMARY = "#FBFBFB"
TEXT_MUTED = "#B8BCC4"
TEXT_FAINT = "#A0A8B5"
STATUS_INFO = "#5FA8C7"       # pass / low
STATUS_WARN = "#D9A24A"       # warn / medium
STATUS_FAIL = "#D85C46"       # fail / high
STATUS_CRIT = "#F0506E"       # critical
STATUS_OK = "#7BC98C"         # healthy / enabled

SEVERITY_COLORS = {
    "Critical": STATUS_CRIT,
    "High": STATUS_FAIL,
    "Medium": STATUS_WARN,
    "Low": STATUS_INFO,
    "Info": "#8B929C",
}
SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Info")
SEVERITY_RANK = {"Critical": -1, "High": 0, "Medium": 1, "Low": 2, "Info": 3}


def mono_font(size: int = 9, bold: bool = False) -> QFont:
    font = QFont()
    font.setFamilies(["Cascadia Mono", "Consolas", "monospace"])
    font.setPointSize(size)
    font.setBold(bold)
    return font


def ui_font(size: int = 9, bold: bool = False) -> QFont:
    font = QFont("Segoe UI", size)
    font.setBold(bold)
    return font


def score_color(score: Optional[float]) -> str:
    if score is None:
        return TEXT_FAINT
    return STATUS_OK if score >= 80 else STATUS_WARN if score >= 60 else STATUS_FAIL
