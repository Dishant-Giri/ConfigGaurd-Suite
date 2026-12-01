"""Colour constants, fonts and the application stylesheet.

Font families are applied in code (see ``ui_font`` and ``mono_font``) because a
QSS ``font-family`` rule would override ``QWidget.setFont`` and cannot express a
reliable fallback chain. The stylesheet only controls sizes, weights, colours,
borders and spacing.
"""

from __future__ import annotations

from string import Template

from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import QApplication

NAVY = "#1B365D"
NAVY_DARK = "#122641"
NAVY_LIGHT = "#2A4A7A"

SLATE_900 = "#1E293B"
SLATE_700 = "#334155"
SLATE_500 = "#64748B"
SLATE_300 = "#CBD5E1"
SLATE_200 = "#E2E8F0"
SLATE_100 = "#F1F5F9"
SLATE_50 = "#F8FAFC"
WHITE = "#FFFFFF"

SEVERITY_ORDER = ("Critical", "High", "Medium", "Low")
SEVERITY_COLORS = {
    "Critical": "#9B1C1C",
    "High": "#C2410C",
    "Medium": "#A16207",
    "Low": "#2F6B9A",
}

VERDICT_COLORS = {
    "Safe": "#2F7D4F",
    "Suspicious": "#A16207",
    "Phishing": "#9B1C1C",
}

# Lower-case lookup used to colour verdict and rating text anywhere in the UI.
STATUS_COLORS = {
    "safe": VERDICT_COLORS["Safe"],
    "suspicious": VERDICT_COLORS["Suspicious"],
    "phishing": VERDICT_COLORS["Phishing"],
    "strong": "#2F7D4F",
    "acceptable": "#2F6B9A",
    "weak": "#A16207",
    "critical risk": "#9B1C1C",
}

UI_FONT_FAMILIES = ("Segoe UI", "Helvetica Neue", "Arial", "Sans Serif")
MONO_FONT_FAMILIES = ("Consolas", "Cascadia Mono", "DejaVu Sans Mono", "Courier New", "Monospace")


def severity_key(value: object) -> str:
    """Return the canonical capitalised severity name for any input."""
    text = str(value or "").strip().title()
    return text if text in SEVERITY_COLORS else text or "Low"


def severity_rank(value: object) -> int:
    key = severity_key(value)
    return SEVERITY_ORDER.index(key) if key in SEVERITY_ORDER else len(SEVERITY_ORDER)


def status_color(text: object) -> str | None:
    return STATUS_COLORS.get(str(text or "").strip().lower())


def ui_font(point_size: float = 10.0) -> QFont:
    font = QFont()
    font.setFamilies(list(UI_FONT_FAMILIES))
    font.setPointSizeF(point_size)
    return font


def mono_font(point_size: float = 10.0) -> QFont:
    font = QFont()
    font.setFamilies(list(MONO_FONT_FAMILIES))
    font.setStyleHint(QFont.StyleHint.Monospace)
    font.setFixedPitch(True)
    font.setPointSizeF(point_size)
    return font


_QSS = Template(
    """
QMainWindow { background-color: $slate50; }
QToolTip { background-color: $white; color: $slate900; border: 1px solid $slate300; padding: 4px 6px; }

/* Sidebar */
QFrame#sidebar { background-color: $navy; border: none; }
QLabel#brand { color: $white; font-size: 14pt; font-weight: 600; }
QLabel#brandSub { color: $slate300; font-size: 9pt; }
QLabel#sidebarHint { color: $slate300; font-size: 8.5pt; }
QPushButton#navButton {
    background-color: transparent; color: #DCE6F2; border: none;
    border-left: 3px solid transparent; border-radius: 0px;
    text-align: left; padding: 12px 18px; font-size: 10.5pt;
}
QPushButton#navButton:hover { background-color: $navyLight; }
QPushButton#navButton:checked {
    background-color: $navyDark; color: $white; font-weight: 600;
    border-left: 3px solid $white;
}

/* Typography */
QLabel#pageTitle { color: $navy; font-size: 17pt; font-weight: 600; }
QLabel#pageSubtitle { color: $slate500; font-size: 10pt; }
QLabel#sectionTitle { color: $slate700; font-size: 10pt; font-weight: 600; }
QLabel#infoLabel { color: $slate700; }
QLabel#mutedLabel { color: $slate500; font-size: 9pt; }
QLabel#targetLabel { color: $slate900; }

/* Inline messages */
QLabel#inlineMessage { padding: 8px 12px; border: 1px solid $slate300; border-radius: 4px; }
QLabel#inlineMessage[kind="error"] { background-color: #FDF2F2; border-color: #E3B5B5; color: #9B1C1C; }
QLabel#inlineMessage[kind="info"] { background-color: #EEF3F9; border-color: #C5D3E6; color: $navy; }
QLabel#noteLabel {
    background-color: $slate100; border: 1px solid $slate300; border-radius: 4px;
    padding: 8px 10px; color: $slate700; font-size: 9pt;
}

/* Cards */
QFrame#card { background-color: $white; border: 1px solid $slate300; border-radius: 4px; }
QLabel#kpiTitle { color: $slate500; font-size: 8.5pt; font-weight: 600; }
QLabel#kpiValue { color: $navy; font-size: 20pt; font-weight: 600; }
QLabel#kpiCaption { color: $slate500; font-size: 8.5pt; }

/* Drop zone */
QFrame#dropZone { background-color: $slate50; border: 1px dashed $slate500; border-radius: 4px; }
QFrame#dropZone[active="true"] { background-color: #EAF0F8; border: 1px solid $navy; }
QLabel#dropPrompt { color: $slate700; }

/* Buttons */
QPushButton {
    background-color: $white; color: $navy; border: 1px solid $slate300;
    border-radius: 4px; padding: 6px 14px; min-height: 18px;
}
QPushButton:hover { border-color: $navy; background-color: $slate100; }
QPushButton:pressed { background-color: $slate200; }
QPushButton:disabled { color: $slate500; background-color: $slate100; border-color: $slate200; }
QPushButton#primary { background-color: $navy; color: $white; border: 1px solid $navy; }
QPushButton#primary:hover { background-color: $navyLight; border-color: $navyLight; }
QPushButton#primary:pressed { background-color: $navyDark; }
QPushButton#primary:disabled { background-color: $slate300; border-color: $slate300; color: $white; }

/* Inputs */
QLineEdit, QPlainTextEdit, QComboBox {
    background-color: $white; color: $slate900; border: 1px solid $slate300;
    border-radius: 4px; padding: 5px 8px;
    selection-background-color: $navy; selection-color: $white;
}
QPlainTextEdit { font-size: 9.5pt; }
QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus { border: 1px solid $navy; }
QLineEdit:disabled, QComboBox:disabled { background-color: $slate100; color: $slate500; }
QComboBox { min-height: 18px; }
QComboBox QAbstractItemView {
    background-color: $white; border: 1px solid $slate300; outline: 0;
    selection-background-color: $navy; selection-color: $white;
}

/* Tables */
QTableWidget {
    background-color: $white; alternate-background-color: $slate50;
    border: 1px solid $slate300; gridline-color: $slate200;
    selection-background-color: #DCE6F2; selection-color: $slate900;
}
QHeaderView::section {
    background-color: $slate100; color: $slate700; border: none;
    border-bottom: 1px solid $slate300; border-right: 1px solid $slate200;
    padding: 6px 8px; font-weight: 600;
}
QTableCornerButton::section { background-color: $slate100; border: none; }

QSplitter::handle { background-color: transparent; }

/* Status bar */
QStatusBar { background-color: $white; border-top: 1px solid $slate300; }
QStatusBar QLabel { color: $slate700; padding: 2px 8px; }
"""
)


def build_stylesheet() -> str:
    return _QSS.substitute(
        navy=NAVY, navyDark=NAVY_DARK, navyLight=NAVY_LIGHT,
        slate900=SLATE_900, slate700=SLATE_700, slate500=SLATE_500,
        slate300=SLATE_300, slate200=SLATE_200, slate100=SLATE_100,
        slate50=SLATE_50, white=WHITE,
    )


def apply_theme(app: QApplication) -> None:
    app.setStyle("Fusion")
    app.setFont(ui_font(10.0))
    app.setStyleSheet(build_stylesheet())
