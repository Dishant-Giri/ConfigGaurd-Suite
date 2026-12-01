"""Reusable widgets shared by the ConfigGuard and PhishGuard tabs."""

from __future__ import annotations

from typing import Any, Mapping, Sequence

import matplotlib

matplotlib.use("QtAgg")

from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg  # noqa: E402
from matplotlib.figure import Figure  # noqa: E402
from matplotlib.ticker import MaxNLocator  # noqa: E402
from PyQt6.QtCore import QMimeData, QPointF, QRectF, Qt, pyqtSignal  # noqa: E402
from PyQt6.QtGui import QColor, QFont, QPainter, QPen  # noqa: E402
from PyQt6.QtWidgets import (  # noqa: E402
    QAbstractItemView,
    QFrame,
    QHeaderView,
    QLabel,
    QPlainTextEdit,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from gui import theme  # noqa: E402

EMPTY_VALUE = "-"


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def pick(mapping: Mapping[str, Any], *keys: str, default: Any = "") -> Any:
    """Return the first present, non-None value among ``keys``."""
    for key in keys:
        value = mapping.get(key)
        if value is not None:
            return value
    return default


def repolish(widget: QWidget) -> None:
    """Re-apply the stylesheet after a dynamic property changed."""
    widget.style().unpolish(widget)
    widget.style().polish(widget)
    widget.update()


def local_file_from_mime(mime: QMimeData) -> str | None:
    if not mime.hasUrls():
        return None
    for url in mime.urls():
        if url.isLocalFile():
            return url.toLocalFile()
    return None


def make_item(
    text: object,
    *,
    color: str | None = None,
    bold: bool = False,
    mono: bool = False,
    numeric: float | int | None = None,
    align: Qt.AlignmentFlag | None = None,
) -> QTableWidgetItem:
    item = QTableWidgetItem()
    if numeric is not None:
        item.setData(Qt.ItemDataRole.DisplayRole, numeric)
    else:
        item.setText("" if text is None else str(text))
    item.setToolTip("" if text is None else str(text))
    if color:
        item.setForeground(QColor(color))
    if mono or bold:
        font = theme.mono_font(9.5) if mono else QFont(item.font())
        font.setBold(bold)
        item.setFont(font)
    if align is not None:
        item.setTextAlignment(int((align | Qt.AlignmentFlag.AlignVCenter).value))
    return item


def configure_table(
    table: QTableWidget, headers: Sequence[str], stretch_column: int | None = None
) -> None:
    table.setColumnCount(len(headers))
    table.setHorizontalHeaderLabels(list(headers))
    table.verticalHeader().setVisible(False)
    table.verticalHeader().setDefaultSectionSize(28)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.setAlternatingRowColors(True)
    table.setWordWrap(False)
    table.setTextElideMode(Qt.TextElideMode.ElideRight)
    header = table.horizontalHeader()
    header.setHighlightSections(False)
    for index in range(len(headers)):
        mode = (
            QHeaderView.ResizeMode.Stretch
            if index == stretch_column
            else QHeaderView.ResizeMode.ResizeToContents
        )
        header.setSectionResizeMode(index, mode)


# --------------------------------------------------------------------------
# Layout building blocks
# --------------------------------------------------------------------------

class PageHeader(QWidget):
    def __init__(self, title: str, subtitle: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(2)
        title_label = QLabel(title)
        title_label.setObjectName("pageTitle")
        subtitle_label = QLabel(subtitle)
        subtitle_label.setObjectName("pageSubtitle")
        layout.addWidget(title_label)
        layout.addWidget(subtitle_label)


class Card(QFrame):
    """White bordered container with an optional section title."""

    def __init__(self, title: str | None = None, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(12, 10, 12, 12)
        self.body.setSpacing(8)
        if title:
            label = QLabel(title)
            label.setObjectName("sectionTitle")
            self.body.addWidget(label)


class InlineMessage(QLabel):
    """Hidden-by-default banner for validation errors and short notices."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("inlineMessage")
        self.setWordWrap(True)
        self.setProperty("kind", "info")
        self.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.hide()

    def show_error(self, text: str) -> None:
        self._show("error", text)

    def show_info(self, text: str) -> None:
        self._show("info", text)

    def clear_message(self) -> None:
        self.setText("")
        self.hide()

    def _show(self, kind: str, text: str) -> None:
        self.setProperty("kind", kind)
        repolish(self)
        self.setText(text)
        self.show()


class DropZone(QFrame):
    """Dashed target that emits the path of a dropped local file."""

    file_dropped = pyqtSignal(str)

    def __init__(self, prompt: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("dropZone")
        self.setAcceptDrops(True)
        self.setProperty("active", False)
        self.setMinimumHeight(52)
        label = QLabel(prompt)
        label.setObjectName("dropPrompt")
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        label.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.addWidget(label)

    def _set_active(self, active: bool) -> None:
        self.setProperty("active", active)
        repolish(self)

    def dragEnterEvent(self, event) -> None:  # noqa: N802 (Qt naming)
        if local_file_from_mime(event.mimeData()):
            event.acceptProposedAction()
            self._set_active(True)
        else:
            event.ignore()

    def dragMoveEvent(self, event) -> None:  # noqa: N802
        if local_file_from_mime(event.mimeData()):
            event.acceptProposedAction()

    def dragLeaveEvent(self, event) -> None:  # noqa: N802
        self._set_active(False)
        super().dragLeaveEvent(event)

    def dropEvent(self, event) -> None:  # noqa: N802
        self._set_active(False)
        path = local_file_from_mime(event.mimeData())
        if path:
            event.acceptProposedAction()
            self.file_dropped.emit(path)


class CodeEditor(QPlainTextEdit):
    """Monospace editor that treats dropped files as a request to open them."""

    file_dropped = pyqtSignal(str)

    def __init__(self, placeholder: str = "", read_only: bool = False, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFont(theme.mono_font(10.0))
        self.setPlaceholderText(placeholder)
        self.setReadOnly(read_only)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)

    def dragEnterEvent(self, event) -> None:  # noqa: N802
        if local_file_from_mime(event.mimeData()):
            event.acceptProposedAction()
        else:
            super().dragEnterEvent(event)

    def dragMoveEvent(self, event) -> None:  # noqa: N802
        if local_file_from_mime(event.mimeData()):
            event.acceptProposedAction()
        else:
            super().dragMoveEvent(event)

    def dropEvent(self, event) -> None:  # noqa: N802
        path = local_file_from_mime(event.mimeData())
        if path:
            event.acceptProposedAction()
            self.file_dropped.emit(path)
        else:
            super().dropEvent(event)


# --------------------------------------------------------------------------
# KPI card
# --------------------------------------------------------------------------

class KPICard(QFrame):
    """Single metric tile. Shows a neutral dash until a real value is set."""

    def __init__(self, title: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("card")
        self._title = QLabel(title.upper())
        self._title.setObjectName("kpiTitle")
        self._value = QLabel(EMPTY_VALUE)
        self._value.setObjectName("kpiValue")
        self._caption = QLabel("")
        self._caption.setObjectName("kpiCaption")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(2)
        layout.addWidget(self._title)
        layout.addWidget(self._value)
        layout.addWidget(self._caption)
        self.setMinimumWidth(120)

    def set_value(self, value: str, caption: str = "", color: str | None = None) -> None:
        self._value.setText(value)
        self._value.setStyleSheet(f"color: {color};" if color else "")
        self._caption.setText(caption)

    def clear(self) -> None:
        self.set_value(EMPTY_VALUE)


# --------------------------------------------------------------------------
# Severity chart (Matplotlib)
# --------------------------------------------------------------------------

class SeverityChart(FigureCanvasQTAgg):
    """Horizontal bar chart of findings per severity. Blank until data arrives."""

    def __init__(self, parent: QWidget | None = None) -> None:
        self._figure = Figure(figsize=(4.0, 1.8), dpi=100, facecolor=theme.WHITE)
        super().__init__(self._figure)
        if parent is not None:
            self.setParent(parent)
        self._axes = self._figure.add_subplot(111)
        self.setMinimumHeight(150)
        self.clear()

    def clear(self) -> None:
        self._render(None)

    def update_counts(self, counts: Mapping[str, Any]) -> None:
        self._render({str(k).title(): v for k, v in counts.items()})

    def _render(self, counts: Mapping[str, Any] | None) -> None:
        ax = self._axes
        ax.clear()
        ax.set_facecolor(theme.WHITE)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        for side in ("left", "bottom"):
            ax.spines[side].set_color(theme.SLATE_300)
        ax.tick_params(colors=theme.SLATE_700, labelsize=9, length=0)

        if counts is None:
            ax.set_xticks([])
            ax.set_yticks([])
            ax.text(0.5, 0.5, "No scan yet", transform=ax.transAxes,
                    ha="center", va="center", color=theme.SLATE_500, fontsize=10)
        else:
            labels = list(theme.SEVERITY_ORDER)
            values = [int(counts.get(label, 0) or 0) for label in labels]
            positions = list(range(len(labels)))
            ax.barh(positions, values, height=0.55,
                    color=[theme.SEVERITY_COLORS[label] for label in labels])
            ax.set_yticks(positions)
            ax.set_yticklabels(labels)
            ax.invert_yaxis()
            top = max(max(values), 1)
            ax.set_xlim(0, top * 1.2 + 0.5)
            ax.xaxis.set_major_locator(MaxNLocator(integer=True))
            ax.xaxis.grid(True, color=theme.SLATE_200, linewidth=0.8)
            ax.set_axisbelow(True)
            for position, value in zip(positions, values):
                ax.text(value + top * 0.03, position, str(value), va="center",
                        color=theme.SLATE_900, fontsize=9)

        self._figure.subplots_adjust(left=0.17, right=0.96, top=0.94, bottom=0.16)
        self.draw_idle()


# --------------------------------------------------------------------------
# Risk gauge
# --------------------------------------------------------------------------

class RiskGauge(QWidget):
    """Three-zone horizontal bar (Safe, Suspicious, Phishing) with a score marker."""

    ZONES = (
        ("Safe", 0.0, 33.0, theme.VERDICT_COLORS["Safe"]),
        ("Suspicious", 33.0, 66.0, theme.VERDICT_COLORS["Suspicious"]),
        ("Phishing", 66.0, 100.0, theme.VERDICT_COLORS["Phishing"]),
    )

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._score: float | None = None
        self.setMinimumHeight(72)
        self.setMinimumWidth(240)

    def set_score(self, score: float) -> None:
        self._score = max(0.0, min(100.0, float(score)))
        self.update()

    def clear(self) -> None:
        self._score = None
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802
        painter = QPainter(self)
        left = 1.0
        width = max(self.width() - 2.0, 1.0)
        top, height = 14.0, 22.0
        small = QFont(self.font())
        small.setPointSizeF(9.0)
        painter.setFont(small)

        for name, low, high, color in self.ZONES:
            x0 = left + width * low / 100.0
            x1 = left + width * high / 100.0
            tint = QColor(color)
            tint.setAlpha(55)
            painter.fillRect(QRectF(x0, top, x1 - x0, height), tint)
            if self._score is not None and self._score > low:
                filled = min(self._score, high)
                painter.fillRect(
                    QRectF(x0, top, width * (filled - low) / 100.0, height), QColor(color)
                )
            painter.setPen(QColor(theme.SLATE_700))
            painter.drawText(
                QRectF(x0, top + height + 6, x1 - x0, 18),
                int(Qt.AlignmentFlag.AlignCenter.value),
                name,
            )

        painter.setPen(QPen(QColor(theme.SLATE_300), 1))
        painter.drawRect(QRectF(left, top, width, height))
        for boundary in (33.0, 66.0):
            x = left + width * boundary / 100.0
            painter.drawLine(QPointF(x, top), QPointF(x, top + height))

        if self._score is not None:
            x = left + width * self._score / 100.0
            painter.setPen(QPen(QColor(theme.NAVY), 2))
            painter.drawLine(QPointF(x, top - 7), QPointF(x, top + height + 3))
        painter.end()


# --------------------------------------------------------------------------
# Side-by-side fix panel
# --------------------------------------------------------------------------

class CodeDiffPanel(QWidget):
    """Vulnerable snippet beside the recommended fix for one finding."""

    HINT = "Select a finding to see the vulnerable snippet and the recommended fix."

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._heading = QLabel("")
        self._heading.setObjectName("sectionTitle")
        self._explanation = QLabel("")
        self._explanation.setObjectName("infoLabel")
        self._explanation.setWordWrap(True)

        self._vulnerable = CodeEditor(read_only=True)
        self._vulnerable.setStyleSheet("QPlainTextEdit { background-color: #FBF3F3; }")
        self._fix = CodeEditor(read_only=True)
        self._fix.setStyleSheet("QPlainTextEdit { background-color: #F1F6FB; }")

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)
        splitter.addWidget(self._column("Vulnerable Snippet", self._vulnerable))
        splitter.addWidget(self._column("Recommended Fix", self._fix))

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        layout.addWidget(self._heading)
        layout.addWidget(self._explanation)
        layout.addWidget(splitter, 1)
        self.clear()

    @staticmethod
    def _column(title: str, editor: QPlainTextEdit) -> QWidget:
        box = QWidget()
        layout = QVBoxLayout(box)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        label = QLabel(title)
        label.setObjectName("mutedLabel")
        layout.addWidget(label)
        layout.addWidget(editor, 1)
        return box

    def set_finding(self, finding: Mapping[str, Any]) -> None:
        rule = pick(finding, "rule_id")
        severity = pick(finding, "severity")
        title = pick(finding, "title")
        self._heading.setText(" | ".join(str(p) for p in (rule, severity, title) if p))
        explanation = pick(finding, "explanation")
        self._explanation.setText(f"Why it matters: {explanation}" if explanation else "")
        self._vulnerable.setPlainText(str(pick(finding, "vulnerable_snippet")))
        self._fix.setPlainText(str(pick(finding, "recommended_fix")))

    def show_message(self, message: str) -> None:
        self._heading.setText("")
        self._explanation.setText(message)
        self._vulnerable.clear()
        self._fix.clear()

    def clear(self) -> None:
        self.show_message(self.HINT)
