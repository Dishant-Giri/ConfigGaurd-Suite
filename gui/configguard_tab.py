"""ConfigGuard Auditor view: scan configuration files and review fixes."""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Any

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSplitter,
    QTableWidget,
    QVBoxLayout,
    QWidget,
)

from gui import theme
from gui.widgets import (
    Card,
    CodeDiffPanel,
    CodeEditor,
    DropZone,
    InlineMessage,
    KPICard,
    PageHeader,
    SeverityChart,
    configure_table,
    make_item,
    pick,
)
from gui.workers import (
    ConfigScanWorker,
    PdfExportWorker,
    WorkerRegistry,
    describe_error,
    save_history,
)

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"
DEFAULT_SOURCE = "pasted_content"
MAX_INPUT_BYTES = 2 * 1024 * 1024
SAMPLE_PLACEHOLDER = "Load Sample"


class InputError(ValueError):
    """Raised for files that cannot be scanned (missing, binary, too large)."""


def rating_for(score: float) -> str:
    if score >= 90:
        return "Strong"
    if score >= 70:
        return "Acceptable"
    if score >= 40:
        return "Weak"
    return "Critical Risk"


def read_text_file(path: Path) -> str:
    if not path.is_file():
        raise InputError(f"File not found: {path}")
    if path.stat().st_size > MAX_INPUT_BYTES:
        raise InputError(f"{path.name} is larger than {MAX_INPUT_BYTES // (1024 * 1024)} MB and was not loaded.")
    data = path.read_bytes()
    if b"\x00" in data[:4096]:
        raise InputError(f"{path.name} looks like a binary file. Only text configuration files can be scanned.")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InputError(f"{path.name} is not valid UTF-8 text.") from exc


def _count(counts: dict[str, Any], severity: str) -> int:
    lowered = {str(k).lower(): v for k, v in counts.items()}
    try:
        return int(lowered.get(severity.lower(), 0) or 0)
    except (TypeError, ValueError):
        return 0


class ConfigGuardTab(QWidget):
    activity = pyqtSignal(str)
    latency_measured = pyqtSignal(float)
    history_changed = pyqtSignal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._workers = WorkerRegistry(self)
        self._result: dict[str, Any] | None = None
        self._findings: list[dict[str, Any]] = []
        self._source_name = DEFAULT_SOURCE
        self._loading_text = False
        self._busy = False
        self._build_ui()
        self._populate_samples()
        self._reset_results()

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(20, 16, 20, 12)
        outer.setSpacing(10)
        outer.addWidget(
            PageHeader(
                "ConfigGuard Auditor",
                "Scan AWS IAM policies, S3 bucket policies, Dockerfiles and .env files for misconfigurations.",
            )
        )
        outer.addLayout(self._build_toolbar())
        self._message = InlineMessage()
        outer.addWidget(self._message)

        upper = QSplitter(Qt.Orientation.Horizontal)
        upper.setChildrenCollapsible(False)
        upper.addWidget(self._build_input_panel())
        upper.addWidget(self._build_results_panel())
        upper.setStretchFactor(0, 2)
        upper.setStretchFactor(1, 3)

        fix_card = Card("Fix Details")
        self._diff = CodeDiffPanel()
        fix_card.body.addWidget(self._diff, 1)

        vertical = QSplitter(Qt.Orientation.Vertical)
        vertical.setChildrenCollapsible(False)
        vertical.addWidget(upper)
        vertical.addWidget(fix_card)
        vertical.setStretchFactor(0, 3)
        vertical.setStretchFactor(1, 2)
        outer.addWidget(vertical, 1)

    def _build_toolbar(self) -> QHBoxLayout:
        row = QHBoxLayout()
        row.setSpacing(8)
        self._btn_open = QPushButton("Open File")
        self._btn_open.clicked.connect(self.open_file)
        self._sample_combo = QComboBox()
        self._sample_combo.setMinimumWidth(220)
        self._sample_combo.activated.connect(self._on_sample_chosen)
        self._btn_scan = QPushButton("Run Scan")
        self._btn_scan.setObjectName("primary")
        self._btn_scan.clicked.connect(self.run_scan)
        self._btn_clear = QPushButton("Clear")
        self._btn_clear.clicked.connect(self.clear_all)
        self._btn_export = QPushButton("Export Audit PDF")
        self._btn_export.clicked.connect(self.export_pdf)
        for widget in (self._btn_open, self._sample_combo, self._btn_scan, self._btn_clear):
            row.addWidget(widget)
        row.addStretch(1)
        row.addWidget(self._btn_export)
        return row

    def _build_input_panel(self) -> QWidget:
        card = Card("Input")
        drop = DropZone("Drop a configuration file here, or paste content below")
        drop.file_dropped.connect(self._on_file_dropped)
        self._editor = CodeEditor(
            "Paste an IAM policy, S3 bucket policy, Dockerfile or .env content here"
        )
        self._editor.file_dropped.connect(self._on_file_dropped)
        self._editor.textChanged.connect(self._on_text_changed)
        self._source_label = QLabel("")
        self._source_label.setObjectName("mutedLabel")
        card.body.addWidget(drop)
        card.body.addWidget(self._editor, 1)
        card.body.addWidget(self._source_label)
        return card

    def _build_results_panel(self) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        strip = QHBoxLayout()
        strip.setSpacing(10)
        self._kpi_score = KPICard("Security Score")
        self._kpi_latency = KPICard("Scan Latency")
        self._kpi_crit_high = KPICard("Critical / High")
        self._kpi_rating = KPICard("Rating")
        for card in (self._kpi_score, self._kpi_latency, self._kpi_crit_high, self._kpi_rating):
            strip.addWidget(card, 1)
        layout.addLayout(strip)

        chart_card = Card("Findings by Severity")
        self._chart = SeverityChart()
        self._chart.setMaximumHeight(170)
        chart_card.body.addWidget(self._chart)
        layout.addWidget(chart_card)

        table_card = Card("Findings")
        self._summary = QLabel("")
        self._summary.setObjectName("mutedLabel")
        self._table = QTableWidget()
        configure_table(self._table, ("Severity", "Rule ID", "Title", "Location"), stretch_column=2)
        self._table.itemSelectionChanged.connect(self._on_selection_changed)
        table_card.body.addWidget(self._summary)
        table_card.body.addWidget(self._table, 1)
        layout.addWidget(table_card, 1)
        return panel

    def _populate_samples(self) -> None:
        self._sample_combo.clear()
        self._sample_combo.addItem(SAMPLE_PLACEHOLDER, None)
        if SAMPLES_DIR.is_dir():
            for path in sorted(SAMPLES_DIR.iterdir()):
                if path.is_file() and path.suffix.lower() != ".eml":
                    self._sample_combo.addItem(path.name, str(path))
        if self._sample_combo.count() == 1:
            self._sample_combo.setToolTip(f"No sample files found in {SAMPLES_DIR}")

    # ------------------------------------------------------------------
    # Input handling
    # ------------------------------------------------------------------
    def open_file(self) -> None:
        if self._busy:
            return
        # "*ockerfile*" matches both Dockerfile and names such as insecure_dockerfile.
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Open configuration file",
            str(SAMPLES_DIR if SAMPLES_DIR.is_dir() else Path.home()),
            "Configuration files (*.json *.env *.txt *ockerfile*);;All files (*)",
        )
        if path:
            self.load_path(Path(path), scan=True)

    def load_path(self, path: Path, scan: bool = True) -> None:
        try:
            text = read_text_file(path)
        except (InputError, OSError) as exc:
            self._message.show_error(str(exc))
            return
        self._message.clear_message()
        self._loading_text = True
        self._editor.setPlainText(text)
        self._loading_text = False
        self._source_name = path.name
        self._source_label.setText(f"Loaded from: {path}")
        if scan:
            self.run_scan()

    def _on_file_dropped(self, path: str) -> None:
        if not self._busy:
            self.load_path(Path(path), scan=True)

    def _on_sample_chosen(self, index: int) -> None:
        path = self._sample_combo.itemData(index)
        self._sample_combo.setCurrentIndex(0)
        if path and not self._busy:
            self.load_path(Path(path), scan=True)

    def _on_text_changed(self) -> None:
        if self._loading_text:
            return
        if self._source_name != DEFAULT_SOURCE:
            self._source_name = DEFAULT_SOURCE
            self._source_label.setText("Edited content is scanned as pasted content.")

    def clear_all(self) -> None:
        if self._busy:
            return
        self._loading_text = True
        self._editor.clear()
        self._loading_text = False
        self._source_name = DEFAULT_SOURCE
        self._source_label.setText("")
        self._message.clear_message()
        self._reset_results()
        self.activity.emit("ConfigGuard input cleared")

    # ------------------------------------------------------------------
    # Scanning
    # ------------------------------------------------------------------
    def run_scan(self) -> None:
        if self._busy:
            return
        text = self._editor.toPlainText()
        if not text.strip():
            self._message.show_error(
                "Nothing to scan. Paste configuration content, open a file or load a sample."
            )
            return
        if len(text.encode("utf-8")) > MAX_INPUT_BYTES:
            self._message.show_error("The input is larger than 2 MB. Scan a smaller file.")
            return
        self._message.clear_message()
        self._set_busy(True)
        self.activity.emit(f"Scanning {self._source_name}")
        worker = ConfigScanWorker(text, self._source_name)
        worker.succeeded.connect(self._on_result)
        worker.failed.connect(self._on_failed)
        self._workers.start(worker)

    def _on_failed(self, message: str) -> None:
        self._set_busy(False)
        self._message.show_error(f"Scan failed: {message}")
        self.activity.emit("ConfigGuard scan failed")

    def _on_result(self, result: dict) -> None:
        self._set_busy(False)
        self._result = result
        findings = [f for f in (result.get("findings") or []) if isinstance(f, dict)]
        findings.sort(key=lambda f: (theme.severity_rank(f.get("severity")), str(f.get("rule_id", ""))))
        self._findings = findings

        counts = result.get("severity_counts") or {}
        score = float(result.get("security_score") or 0)
        rating = rating_for(score)
        color = theme.status_color(rating)
        latency = float(result.get("scan_time_ms") or 0.0)

        self._kpi_score.set_value(f"{score:.0f}", "out of 100", color)
        self._kpi_latency.set_value(f"{latency:.3f}", "milliseconds")
        self._kpi_crit_high.set_value(
            f"{_count(counts, 'Critical')} / {_count(counts, 'High')}", "findings"
        )
        self._kpi_rating.set_value(rating, "", color)
        self._chart.update_counts(counts)
        self._fill_table()

        file_name = pick(result, "file_name", default=self._source_name)
        file_type = pick(result, "file_type", default="unknown")
        self._summary.setText(
            f"{file_name} | Detected type: {file_type} | {len(findings)} finding(s)"
        )
        self._btn_export.setEnabled(True)

        try:
            save_history("ConfigGuard", str(file_name), score, rating, len(findings))
            self.history_changed.emit()
        except Exception as exc:  # noqa: BLE001
            self._message.show_error(f"Scan finished but history was not saved: {describe_error(exc)}")

        self.latency_measured.emit(latency)
        self.activity.emit(f"ConfigGuard scan complete: {file_name} ({len(findings)} findings)")

    def _fill_table(self) -> None:
        self._table.setRowCount(len(self._findings))
        for row, finding in enumerate(self._findings):
            severity = theme.severity_key(finding.get("severity"))
            self._table.setItem(
                row, 0, make_item(severity, color=theme.SEVERITY_COLORS.get(severity), bold=True)
            )
            self._table.setItem(row, 1, make_item(pick(finding, "rule_id"), mono=True))
            self._table.setItem(row, 2, make_item(pick(finding, "title")))
            self._table.setItem(row, 3, make_item(pick(finding, "location"), mono=True))
        if self._findings:
            self._table.selectRow(0)
        else:
            self._diff.show_message(
                "No findings. The content passed every rule for its detected type."
            )

    def _on_selection_changed(self) -> None:
        rows = self._table.selectionModel().selectedRows()
        if rows and 0 <= rows[0].row() < len(self._findings):
            self._diff.set_finding(self._findings[rows[0].row()])

    # ------------------------------------------------------------------
    # Export
    # ------------------------------------------------------------------
    def export_pdf(self) -> None:
        if self._busy:
            return
        if self._result is None:
            self._message.show_error("Run a scan before exporting an audit report.")
            return
        stem = re.sub(r"[^\w.-]", "_", Path(str(self._result.get("file_name") or "scan")).stem)
        suggested = f"configguard_audit_{stem}_{datetime.now():%Y%m%d_%H%M%S}.pdf"
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Audit PDF", str(Path.home() / suggested), "PDF files (*.pdf)"
        )
        if not path:
            return
        if not path.lower().endswith(".pdf"):
            path += ".pdf"
        self._message.clear_message()
        self._set_busy(True)
        self.activity.emit("Exporting audit PDF")
        worker = PdfExportWorker("config", self._result, path)
        worker.succeeded.connect(self._on_export_done)
        worker.failed.connect(self._on_export_failed)
        self._workers.start(worker)

    def _on_export_done(self, path: str) -> None:
        self._set_busy(False)
        self._message.show_info(f"Audit report saved to {path}")
        self.activity.emit(f"Audit PDF saved: {Path(path).name}")

    def _on_export_failed(self, message: str) -> None:
        self._set_busy(False)
        self._message.show_error(f"PDF export failed: {message}")
        self.activity.emit("Audit PDF export failed")

    # ------------------------------------------------------------------
    # State
    # ------------------------------------------------------------------
    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        for widget in (self._btn_open, self._sample_combo, self._btn_scan, self._btn_clear):
            widget.setEnabled(not busy)
        self._btn_export.setEnabled(not busy and self._result is not None)

    def _reset_results(self) -> None:
        self._result = None
        self._findings = []
        for card in (self._kpi_score, self._kpi_latency, self._kpi_crit_high, self._kpi_rating):
            card.clear()
        self._chart.clear()
        self._table.setRowCount(0)
        self._summary.setText("")
        self._diff.clear()
        self._btn_export.setEnabled(False)

    def shutdown(self) -> None:
        self._workers.wait_all()
