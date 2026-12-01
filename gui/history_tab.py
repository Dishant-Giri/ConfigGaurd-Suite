"""Scan History view: filterable table of every completed scan."""

from __future__ import annotations

from typing import Any

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableWidget,
    QVBoxLayout,
    QWidget,
)

from gui import theme
from gui.widgets import InlineMessage, PageHeader, configure_table, make_item, pick
from gui.workers import describe_error, load_history

ALL_MODULES = "All Modules"
MODULE_CHOICES = (ALL_MODULES, "ConfigGuard", "PhishGuard")
COLUMNS = ("Timestamp", "Module", "Target", "Score", "Verdict", "Findings")


def _as_number(value: Any) -> int | float | None:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return int(number) if number.is_integer() else number


class HistoryTab(QWidget):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._rows: list[dict[str, Any]] = []
        self._build_ui()
        self._update_count_label()

    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(20, 16, 20, 12)
        outer.setSpacing(10)
        outer.addWidget(PageHeader("Scan History", "Every completed scan is stored locally and survives restarts."))

        filters = QHBoxLayout()
        filters.setSpacing(8)
        self._module_filter = QComboBox()
        self._module_filter.addItems(MODULE_CHOICES)
        self._module_filter.currentIndexChanged.connect(self._apply_filters)
        self._search = QLineEdit()
        self._search.setPlaceholderText("Search by target or verdict")
        self._search.setClearButtonEnabled(True)
        self._search.textChanged.connect(self._apply_filters)
        self._btn_refresh = QPushButton("Refresh")
        self._btn_refresh.setObjectName("primary")
        self._btn_refresh.clicked.connect(self.refresh)
        self._count = QLabel("")
        self._count.setObjectName("mutedLabel")
        filters.addWidget(self._module_filter)
        filters.addWidget(self._search, 1)
        filters.addWidget(self._btn_refresh)
        filters.addWidget(self._count)
        outer.addLayout(filters)

        self._message = InlineMessage()
        outer.addWidget(self._message)

        self._table = QTableWidget()
        configure_table(self._table, COLUMNS, stretch_column=2)
        outer.addWidget(self._table, 1)

    def refresh(self) -> None:
        try:
            rows = load_history()
        except Exception as exc:  # noqa: BLE001
            self._message.show_error(f"Could not read scan history: {describe_error(exc)}")
            return
        self._message.clear_message()
        self._rows = sorted(rows, key=lambda r: str(pick(r, "timestamp", "time", "created_at")), reverse=True)
        self._apply_filters()

    def run_scan(self) -> None:
        """Shortcut target: there is nothing to scan here, so reload the table."""
        self.refresh()

    def _apply_filters(self) -> None:
        module = self._module_filter.currentText()
        needle = self._search.text().strip().lower()
        visible = []
        for row in self._rows:
            row_module = str(pick(row, "module"))
            if module != ALL_MODULES and module.lower() not in row_module.lower():
                continue
            if needle:
                haystack = f"{pick(row, 'target')} {pick(row, 'verdict')}".lower()
                if needle not in haystack:
                    continue
            visible.append(row)
        self._fill(visible)
        self._update_count_label(len(visible))

    def _fill(self, rows: list[dict[str, Any]]) -> None:
        self._table.setRowCount(len(rows))
        black = "#000000"
        for index, row in enumerate(rows):
            verdict = str(pick(row, "verdict"))
            score = _as_number(pick(row, "score", default=None))
            findings = _as_number(pick(row, "findings_count", "findings", "finding_count", default=None))
            right = Qt.AlignmentFlag.AlignRight
            self._table.setItem(index, 0, make_item(pick(row, "timestamp", "time", "created_at"), color=black))
            self._table.setItem(index, 1, make_item(pick(row, "module"), color=black))
            self._table.setItem(index, 2, make_item(pick(row, "target"), color=black))
            self._table.setItem(index, 3, make_item("" if score is None else score, numeric=score, align=right, color=black))
            self._table.setItem(index, 4, make_item(verdict, color=theme.status_color(verdict), bold=True))
            self._table.setItem(index, 5, make_item("" if findings is None else findings, numeric=findings, align=right, color=black))

    def _update_count_label(self, shown: int | None = None) -> None:
        total = len(self._rows)
        if total == 0:
            self._count.setText("No scans recorded yet")
        else:
            self._count.setText(f"Showing {total if shown is None else shown} of {total} scans")

    def shutdown(self) -> None:
        return None
