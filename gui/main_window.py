"""Main window: navigation sidebar, stacked views, shortcuts and status bar."""

from __future__ import annotations

from PyQt6.QtGui import QCloseEvent, QKeySequence, QShortcut
from PyQt6.QtWidgets import (
    QButtonGroup,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from gui.configguard_tab import ConfigGuardTab
from gui.history_tab import HistoryTab
from gui.phishguard_tab import PhishGuardTab
from gui.workers import ModelTrainWorker, WorkerRegistry, describe_error, init_history

HISTORY_INDEX = 2


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("ConfigGuard Suite")
        self.resize(1360, 860)
        self.setMinimumSize(1100, 720)

        self._workers = WorkerRegistry(self)
        self.config_tab = ConfigGuardTab()
        self.phish_tab = PhishGuardTab()
        self.history_tab = HistoryTab()
        self._tabs = (self.config_tab, self.phish_tab, self.history_tab)

        self._stack = QStackedWidget()
        for tab in self._tabs:
            self._stack.addWidget(tab)

        central = QWidget()
        layout = QHBoxLayout(central)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self._build_sidebar())
        layout.addWidget(self._stack, 1)
        self.setCentralWidget(central)

        self._build_status_bar()
        self._build_shortcuts()
        self._connect_signals()

        self._set_action("Ready")
        self._start_startup_tasks()

    # ------------------------------------------------------------------
    # Construction
    # ------------------------------------------------------------------
    def _build_sidebar(self) -> QFrame:
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(224)
        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(0, 18, 0, 14)
        layout.setSpacing(0)

        brand = QLabel("ConfigGuard Suite")
        brand.setObjectName("brand")
        brand.setContentsMargins(18, 0, 18, 0)
        sub = QLabel("Security audit toolkit")
        sub.setObjectName("brandSub")
        sub.setContentsMargins(18, 0, 18, 18)
        layout.addWidget(brand)
        layout.addWidget(sub)

        self._nav_group = QButtonGroup(self)
        self._nav_group.setExclusive(True)
        for index, title in enumerate(("ConfigGuard Auditor", "PhishGuard Analyzer", "Scan History")):
            button = QPushButton(title)
            button.setObjectName("navButton")
            button.setCheckable(True)
            button.setChecked(index == 0)
            self._nav_group.addButton(button, index)
            layout.addWidget(button)
        self._nav_group.idClicked.connect(self._switch_view)

        layout.addStretch(1)
        hints = QLabel("Ctrl+O  Open file\nCtrl+Enter  Run scan\nCtrl+E  Export PDF")
        hints.setObjectName("sidebarHint")
        hints.setContentsMargins(18, 0, 18, 0)
        layout.addWidget(hints)
        return sidebar

    def _build_status_bar(self) -> None:
        self._action_label = QLabel("")
        self._latency_label = QLabel("Last scan latency: none yet")
        bar = self.statusBar()
        bar.setSizeGripEnabled(False)
        bar.addWidget(self._action_label, 1)
        bar.addPermanentWidget(self._latency_label)

    def _build_shortcuts(self) -> None:
        bindings = (
            ("Ctrl+O", self._open_file),
            ("Ctrl+Return", self._run_scan),
            ("Ctrl+Enter", self._run_scan),
            ("Ctrl+E", self._export_pdf),
        )
        for sequence, handler in bindings:
            QShortcut(QKeySequence(sequence), self, activated=handler)

    def _connect_signals(self) -> None:
        for tab in (self.config_tab, self.phish_tab):
            tab.activity.connect(self._set_action)
            tab.latency_measured.connect(self._set_latency)
            tab.history_changed.connect(self.history_tab.refresh)

    # ------------------------------------------------------------------
    # Startup
    # ------------------------------------------------------------------
    def _start_startup_tasks(self) -> None:
        try:
            init_history()
        except Exception as exc:  # noqa: BLE001
            self._set_action(f"History database unavailable: {describe_error(exc)}")
        self.history_tab.refresh()

        self.phish_tab.begin_model_setup()
        self._set_action("Preparing phishing model")
        worker = ModelTrainWorker()
        worker.succeeded.connect(self._on_model_ready)
        worker.failed.connect(self._on_model_failed)
        self._workers.start(worker)

    def _on_model_ready(self, seconds: float) -> None:
        self.phish_tab.finish_model_setup()
        self._set_action(f"Phishing model ready ({seconds:.2f} s)")

    def _on_model_failed(self, message: str) -> None:
        self.phish_tab.finish_model_setup(error=message)
        self._set_action("Phishing model could not be prepared")

    # ------------------------------------------------------------------
    # Navigation and actions
    # ------------------------------------------------------------------
    def _switch_view(self, index: int) -> None:
        self._stack.setCurrentIndex(index)
        if index == HISTORY_INDEX:
            self.history_tab.refresh()

    def _dispatch(self, method: str, label: str) -> None:
        handler = getattr(self._stack.currentWidget(), method, None)
        if callable(handler):
            handler()
        else:
            self._set_action(f"{label} is not available in this view")

    def _open_file(self) -> None:
        self._dispatch("open_file", "Open file")

    def _run_scan(self) -> None:
        self._dispatch("run_scan", "Run scan")

    def _export_pdf(self) -> None:
        self._dispatch("export_pdf", "Export PDF")

    def _set_action(self, message: str) -> None:
        self._action_label.setText(message)

    def _set_latency(self, milliseconds: float) -> None:
        self._latency_label.setText(f"Last scan latency: {milliseconds:.3f} ms")

    # ------------------------------------------------------------------
    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802
        self._workers.wait_all()
        for tab in self._tabs:
            tab.shutdown()
        super().closeEvent(event)
