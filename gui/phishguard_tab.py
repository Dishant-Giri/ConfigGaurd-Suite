"""PhishGuard Analyzer view: URL and .eml phishing analysis."""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSplitter,
    QTableWidget,
    QVBoxLayout,
    QWidget,
)

from gui import theme
from gui.widgets import (
    Card,
    DropZone,
    InlineMessage,
    KPICard,
    PageHeader,
    RiskGauge,
    configure_table,
    make_item,
    pick,
)
from gui.workers import (
    PdfExportWorker,
    PhishEmlWorker,
    PhishUrlWorker,
    WorkerRegistry,
    describe_error,
    save_history,
)

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"
MAX_URL_LENGTH = 2048
MAX_EML_BYTES = 10 * 1024 * 1024
SAMPLE_PLACEHOLDER = "Load Sample"
FLAG_WORDS = {"suspicious", "risk", "risky", "high", "fail", "failed", "flagged", "phishing", "warning"}

MODEL_NOTE = (
    "Model note: the baseline classifier is trained on a small built-in synthetic seed "
    "dataset, not on real-world traffic. Treat verdicts as indicative and corroborate "
    "them with other sources before acting."
)


def _number(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _percent(value: Any) -> float | None:
    number = _number(value)
    if number is None:
        return None
    return number * 100.0 if 0.0 <= number <= 1.0 else number


def _normalise_row(row: Any) -> tuple[str, str, str, str, bool]:
    """Return (name, value, signal, reason, flagged) for a feature or check row."""
    if not isinstance(row, Mapping):
        return str(row), "", "", "", False
    name = str(pick(row, "feature", "name", "check", "label"))
    value = str(pick(row, "value", "observed"))
    reason = str(pick(row, "reason", "explanation", "detail", "description"))
    flag = pick(row, "flagged", "suspicious", "is_suspicious", "risky", default=None)
    signal = pick(row, "signal", "impact", "status", "severity", default="")
    flagged = flag if isinstance(flag, bool) else str(signal).strip().lower() in FLAG_WORDS
    label = str(signal) if isinstance(signal, str) and signal else ("Risk indicator" if flagged else "Normal")
    return name, value, label, reason, flagged


class PhishGuardTab(QWidget):
    activity = pyqtSignal(str)
    latency_measured = pyqtSignal(float)
    history_changed = pyqtSignal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._workers = WorkerRegistry(self)
        self._result: dict[str, Any] | None = None
        self._pending: tuple[str, str] = ("URL", "")
        self._last_eml: str | None = None
        self._busy = False
        self._model_ready = False
        self._build_ui()
        self._populate_samples()
        self._reset_results()
        self._refresh_controls()

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        outer = QVBoxLayout(self)
        outer.setContentsMargins(20, 16, 20, 12)
        outer.setSpacing(10)
        outer.addWidget(
            PageHeader(
                "PhishGuard Analyzer",
                "Analyze a URL or an .eml message for phishing indicators, with a reason for every signal.",
            )
        )

        input_card = Card()
        url_row = QHBoxLayout()
        url_row.setSpacing(8)
        self._url_input = QLineEdit()
        self._url_input.setPlaceholderText("Enter a URL to analyze, for example https://example.com/login")
        self._url_input.returnPressed.connect(self.analyze_url)
        self._btn_analyze = QPushButton("Analyze URL")
        self._btn_analyze.setObjectName("primary")
        self._btn_analyze.clicked.connect(self.analyze_url)
        url_row.addWidget(self._url_input, 1)
        url_row.addWidget(self._btn_analyze)

        eml_row = QHBoxLayout()
        eml_row.setSpacing(8)
        self._btn_upload = QPushButton("Upload .eml")
        self._btn_upload.clicked.connect(self.open_file)
        self._sample_combo = QComboBox()
        self._sample_combo.setMinimumWidth(220)
        self._sample_combo.activated.connect(self._on_sample_chosen)
        drop = DropZone("Drop an .eml file here")
        drop.setMinimumHeight(38)
        drop.file_dropped.connect(self._on_file_dropped)
        eml_row.addWidget(self._btn_upload)
        eml_row.addWidget(self._sample_combo)
        eml_row.addWidget(drop, 1)
        input_card.body.addLayout(url_row)
        input_card.body.addLayout(eml_row)
        outer.addWidget(input_card)

        self._message = InlineMessage()
        outer.addWidget(self._message)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)
        splitter.addWidget(self._build_assessment_panel())
        splitter.addWidget(self._build_tables_panel())
        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 5)
        outer.addWidget(splitter, 1)

        footer = QHBoxLayout()
        footer.addStretch(1)
        self._btn_export = QPushButton("Export Forensic PDF")
        self._btn_export.clicked.connect(self.export_pdf)
        footer.addWidget(self._btn_export)
        outer.addLayout(footer)

    def _build_assessment_panel(self) -> QWidget:
        card = Card("Risk Assessment")
        grid = QGridLayout()
        grid.setSpacing(10)
        self._kpi_verdict = KPICard("Verdict")
        self._kpi_risk = KPICard("Risk Score")
        self._kpi_conf = KPICard("Confidence")
        self._kpi_latency = KPICard("Scan Latency")
        grid.addWidget(self._kpi_verdict, 0, 0)
        grid.addWidget(self._kpi_risk, 0, 1)
        grid.addWidget(self._kpi_conf, 1, 0)
        grid.addWidget(self._kpi_latency, 1, 1)
        card.body.addLayout(grid)

        self._gauge = RiskGauge()
        card.body.addWidget(self._gauge)

        self._target = QLabel("")
        self._target.setObjectName("targetLabel")
        self._target.setFont(theme.mono_font(9.0))
        self._target.setWordWrap(True)
        self._target.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        card.body.addWidget(self._target)

        note = QLabel(MODEL_NOTE)
        note.setObjectName("noteLabel")
        note.setWordWrap(True)
        card.body.addStretch(1)
        card.body.addWidget(note)
        card.setMinimumWidth(340)
        return card

    def _build_tables_panel(self) -> QWidget:
        feature_card = Card("Feature Breakdown")
        self._feature_table = QTableWidget()
        configure_table(
            self._feature_table, ("Check", "Observed Value", "Signal", "Plain-Language Reason"), stretch_column=3
        )
        feature_card.body.addWidget(self._feature_table, 1)

        links_card = Card("Extracted Links (email scans)")
        self._links_table = QTableWidget()
        configure_table(self._links_table, ("URL", "Verdict", "Risk Score"), stretch_column=0)
        links_card.body.addWidget(self._links_table, 1)

        splitter = QSplitter(Qt.Orientation.Vertical)
        splitter.setChildrenCollapsible(False)
        splitter.addWidget(feature_card)
        splitter.addWidget(links_card)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        return splitter

    def _populate_samples(self) -> None:
        self._sample_combo.clear()
        self._sample_combo.addItem(SAMPLE_PLACEHOLDER, None)
        if SAMPLES_DIR.is_dir():
            for path in sorted(SAMPLES_DIR.glob("*.eml")):
                self._sample_combo.addItem(path.name, str(path))
        if self._sample_combo.count() == 1:
            self._sample_combo.setToolTip(f"No .eml samples found in {SAMPLES_DIR}")

    # ------------------------------------------------------------------
    # Model readiness (driven by MainWindow)
    # ------------------------------------------------------------------
    def begin_model_setup(self) -> None:
        self._model_ready = False
        self._message.show_info("Preparing the phishing model. Analysis unlocks when it is ready.")
        self._refresh_controls()

    def finish_model_setup(self, error: str | None = None) -> None:
        self._model_ready = True
        if error:
            self._message.show_error(f"The phishing model could not be prepared: {error}")
        else:
            self._message.clear_message()
        self._refresh_controls()

    # ------------------------------------------------------------------
    # URL analysis
    # ------------------------------------------------------------------
    def run_scan(self) -> None:
        """Shortcut target: analyze the URL box, or re-run the last email."""
        if self._url_input.text().strip() or not self._last_eml:
            self.analyze_url()
        else:
            self.analyze_eml(Path(self._last_eml))

    def analyze_url(self) -> None:
        if self._busy or not self._model_ready:
            return
        url = self._url_input.text().strip()
        if not url:
            self._message.show_error("Enter a URL to analyze, or upload an .eml file.")
            return
        if re.search(r"\s", url):
            self._message.show_error("A URL cannot contain spaces. Check the text and try again.")
            return
        if len(url) > MAX_URL_LENGTH:
            self._message.show_error(f"The URL is longer than {MAX_URL_LENGTH} characters.")
            return
        self._message.clear_message()
        self._pending = ("URL", url)
        self._begin_scan(f"Analyzing URL {url[:60]}")
        self._start(PhishUrlWorker(url))

    # ------------------------------------------------------------------
    # Email analysis
    # ------------------------------------------------------------------
    def open_file(self) -> None:
        if self._busy or not self._model_ready:
            return
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Open email message",
            str(SAMPLES_DIR if SAMPLES_DIR.is_dir() else Path.home()),
            "Email messages (*.eml);;All files (*)",
        )
        if path:
            self.analyze_eml(Path(path))

    def _on_file_dropped(self, path: str) -> None:
        self.analyze_eml(Path(path))

    def _on_sample_chosen(self, index: int) -> None:
        path = self._sample_combo.itemData(index)
        self._sample_combo.setCurrentIndex(0)
        if path:
            self.analyze_eml(Path(path))

    def analyze_eml(self, path: Path) -> None:
        if self._busy or not self._model_ready:
            return
        if path.suffix.lower() != ".eml":
            self._message.show_error(f"{path.name} is not an .eml file.")
            return
        try:
            size = path.stat().st_size
        except OSError as exc:
            self._message.show_error(f"Cannot read {path.name}: {exc.strerror or exc}")
            return
        if size == 0:
            self._message.show_error(f"{path.name} is empty.")
            return
        if size > MAX_EML_BYTES:
            self._message.show_error(f"{path.name} is larger than 10 MB and was not analyzed.")
            return
        self._message.clear_message()
        self._last_eml = str(path)
        self._pending = ("Email", path.name)
        self._begin_scan(f"Analyzing email {path.name}")
        self._start(PhishEmlWorker(str(path)))

    # ------------------------------------------------------------------
    # Worker plumbing and results
    # ------------------------------------------------------------------
    def _begin_scan(self, status: str) -> None:
        self._set_busy(True)
        self.activity.emit(status)

    def _start(self, worker) -> None:
        worker.succeeded.connect(self._on_result)
        worker.failed.connect(self._on_failed)
        self._workers.start(worker)

    def _on_failed(self, message: str) -> None:
        self._set_busy(False)
        self._message.show_error(f"Analysis failed: {message}")
        self.activity.emit("PhishGuard analysis failed")

    def _on_result(self, result: dict) -> None:
        self._set_busy(False)
        self._result = result
        mode, target = self._pending

        verdict = str(pick(result, "verdict", default="Unknown")).strip().title()
        color = theme.status_color(verdict)
        risk = _number(pick(result, "risk_score", "risk", default=None))
        confidence = _percent(pick(result, "confidence", default=None))
        latency = _number(result.get("scan_time_ms")) or 0.0

        self._kpi_verdict.set_value(verdict, mode, color)
        self._kpi_risk.set_value("-" if risk is None else f"{risk:.0f}", "out of 100", color)
        self._kpi_conf.set_value("-" if confidence is None else f"{confidence:.1f}%", "model confidence")
        self._kpi_latency.set_value(f"{latency:.3f}", "milliseconds")
        if risk is not None:
            self._gauge.set_score(risk)
        else:
            self._gauge.clear()
        self._target.setText(self._describe_target(mode, target, result))

        rows = list(pick(result, "header_checks", "email_checks", default=[]) or [])
        rows += list(pick(result, "features", default=[]) or [])
        flagged = self._fill_feature_table(rows)
        links = list(pick(result, "links", "extracted_links", "urls", default=[]) or [])
        flagged += self._fill_links_table(links)
        self._btn_export.setEnabled(True)

        try:
            save_history("PhishGuard", target, risk if risk is not None else 0, verdict, flagged)
            self.history_changed.emit()
        except Exception as exc:  # noqa: BLE001
            self._message.show_error(f"Analysis finished but history was not saved: {describe_error(exc)}")

        self.latency_measured.emit(latency)
        self.activity.emit(f"PhishGuard {mode.lower()} analysis complete: {verdict}")

    @staticmethod
    def _describe_target(mode: str, target: str, result: Mapping[str, Any]) -> str:
        lines = [f"{mode}: {target}"]
        subject = pick(result, "subject")
        if subject:
            lines.append(f"Subject: {subject}")
        return "\n".join(lines)

    def _fill_feature_table(self, rows: list[Any]) -> int:
        self._feature_table.setRowCount(len(rows))
        flagged_count = 0
        for index, raw in enumerate(rows):
            name, value, signal, reason, flagged = _normalise_row(raw)
            flagged_count += int(flagged)
            tint = theme.VERDICT_COLORS["Suspicious"] if flagged else theme.SLATE_700
            self._feature_table.setItem(index, 0, make_item(name, bold=True))
            self._feature_table.setItem(index, 1, make_item(value, mono=True))
            self._feature_table.setItem(index, 2, make_item(signal, color=tint, bold=flagged))
            self._feature_table.setItem(index, 3, make_item(reason))
        return flagged_count

    def _fill_links_table(self, links: list[Any]) -> int:
        self._links_table.setRowCount(len(links))
        risky = 0
        for index, raw in enumerate(links):
            if isinstance(raw, Mapping):
                url = str(pick(raw, "url", "link", "href"))
                verdict = str(pick(raw, "verdict")).strip().title()
                risk = _number(pick(raw, "risk_score", "risk", default=None))
            else:
                url, verdict, risk = str(raw), "", None
            risky += int(verdict.lower() in {"suspicious", "phishing"})
            self._links_table.setItem(index, 0, make_item(url, mono=True))
            self._links_table.setItem(index, 1, make_item(verdict, color=theme.status_color(verdict), bold=True))
            if risk is None:
                self._links_table.setItem(index, 2, make_item(""))
            else:
                self._links_table.setItem(
                    index, 2, make_item(f"{risk:.0f}", numeric=round(risk), align=Qt.AlignmentFlag.AlignRight)
                )
        return risky

    # ------------------------------------------------------------------
    # Export
    # ------------------------------------------------------------------
    def export_pdf(self) -> None:
        if self._busy:
            return
        if self._result is None:
            self._message.show_error("Run an analysis before exporting a forensic report.")
            return
        _, target = self._pending
        stem = re.sub(r"[^\w.-]", "_", Path(target).stem if self._pending[0] == "Email" else "url")
        suggested = f"phishguard_forensic_{stem}_{datetime.now():%Y%m%d_%H%M%S}.pdf"
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Forensic PDF", str(Path.home() / suggested), "PDF files (*.pdf)"
        )
        if not path:
            return
        if not path.lower().endswith(".pdf"):
            path += ".pdf"
        self._message.clear_message()
        self._set_busy(True)
        self.activity.emit("Exporting forensic PDF")
        worker = PdfExportWorker("phish", self._result, path)
        worker.succeeded.connect(self._on_export_done)
        worker.failed.connect(self._on_export_failed)
        self._workers.start(worker)

    def _on_export_done(self, path: str) -> None:
        self._set_busy(False)
        self._message.show_info(f"Forensic report saved to {path}")
        self.activity.emit(f"Forensic PDF saved: {Path(path).name}")

    def _on_export_failed(self, message: str) -> None:
        self._set_busy(False)
        self._message.show_error(f"PDF export failed: {message}")
        self.activity.emit("Forensic PDF export failed")

    # ------------------------------------------------------------------
    # State
    # ------------------------------------------------------------------
    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        self._refresh_controls()

    def _refresh_controls(self) -> None:
        enabled = self._model_ready and not self._busy
        for widget in (self._url_input, self._btn_analyze, self._btn_upload, self._sample_combo):
            widget.setEnabled(enabled)
        self._btn_export.setEnabled(not self._busy and self._result is not None)

    def _reset_results(self) -> None:
        self._result = None
        for card in (self._kpi_verdict, self._kpi_risk, self._kpi_conf, self._kpi_latency):
            card.clear()
        self._gauge.clear()
        self._target.setText("")
        self._feature_table.setRowCount(0)
        self._links_table.setRowCount(0)

    def shutdown(self) -> None:
        self._workers.wait_all()
