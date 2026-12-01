"""Background workers and the adapter layer between the GUI and ``core/``.

Every call into ``core/`` goes through a function in this module, so the
widgets never import business logic directly. The ``_CORE_API`` table maps each
role the GUI needs to a module and the accepted function names. If a core
function has a different name, add it to the matching tuple and nothing else
needs to change.

Expected call shapes:
    config scan   fn(text, file_name=...) -> dict   (or fn(path) -> dict)
    url scan      fn(url) -> dict
    eml scan      fn(path) -> dict
    model setup   fn() -> anything (trains and saves the model on first run)
    history add   fn(module=, target=, score=, verdict=, findings_count=)
    history list  fn() -> list of rows (dict, sqlite3.Row or tuple)
    pdf export    fn(result, output_path)
"""

from __future__ import annotations

import importlib
import inspect
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from PyQt6.QtCore import QObject, QThread, pyqtSignal

_CORE_API: dict[str, tuple[str, tuple[str, ...]]] = {
    "config_scan_text": ("core.config_scanner", ("scan_text", "scan_content", "scan_string")),
    "config_scan_file": ("core.config_scanner", ("scan_file", "scan_path")),
    "url_scan": ("core.phish_analyzer", ("analyze_url", "scan_url")),
    "eml_scan": ("core.phish_analyzer", ("analyze_eml", "analyze_email", "scan_eml")),
    "model_setup": (
        "core.phish_analyzer",
        ("ensure_model", "load_or_train_model", "train_model", "load_model"),
    ),
    "history_init": ("core.history_db", ("init_db", "initialize", "setup")),
    "history_add": ("core.history_db", ("add_scan", "record_scan", "save_scan", "insert_scan")),
    "history_list": ("core.history_db", ("get_history", "get_scans", "list_scans", "fetch_history")),
    "pdf_config": (
        "core.pdf_reporter",
        ("export_configguard_report", "generate_configguard_report", "export_config_report"),
    ),
    "pdf_phish": (
        "core.pdf_reporter",
        ("export_phishguard_report", "generate_phishguard_report", "export_phish_report"),
    ),
}

_HISTORY_COLUMNS = ("id", "timestamp", "module", "target", "score", "verdict", "findings_count")


class BackendError(Exception):
    """Raised when a core function is missing or returns something unusable."""


# --------------------------------------------------------------------------
# Adapter helpers
# --------------------------------------------------------------------------

def _resolve(role: str, required: bool = True) -> Callable[..., Any] | None:
    module_name, names = _CORE_API[role]
    try:
        module = importlib.import_module(module_name)
    except ImportError as exc:
        if required:
            raise BackendError(f"Cannot import {module_name}: {exc}") from exc
        return None
    for name in names:
        candidate = getattr(module, name, None)
        if callable(candidate):
            return candidate
    if required:
        raise BackendError(f"{module_name} does not define any of: {', '.join(names)}")
    return None


def _call(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Call ``fn`` passing only the keyword arguments its signature accepts."""
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return fn(*args, **kwargs)
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return fn(*args, **kwargs)
    return fn(*args, **{k: v for k, v in kwargs.items() if k in params})


def _as_result(value: Any, source: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise BackendError(f"{source} returned {type(value).__name__} instead of a result dictionary")
    return dict(value)


def _known_errors() -> tuple[type[Exception], ...]:
    errors: list[type[Exception]] = [BackendError, ValueError, OSError]
    for module_name in ("core.config_scanner", "core.phish_analyzer"):
        try:
            cls = getattr(importlib.import_module(module_name), "ScanError", None)
        except ImportError:
            continue
        if isinstance(cls, type) and issubclass(cls, Exception):
            errors.append(cls)
    return tuple(errors)


def describe_error(exc: BaseException) -> str:
    """Turn an exception into a message that is safe to show inline."""
    if isinstance(exc, _known_errors()):
        return str(exc) or type(exc).__name__
    return f"Unexpected error ({type(exc).__name__}): {exc}"


# --------------------------------------------------------------------------
# Core operations (plain functions, run on worker threads)
# --------------------------------------------------------------------------

def run_config_scan(text: str, file_name: str) -> dict[str, Any]:
    scan_text = _resolve("config_scan_text", required=False)
    if scan_text is not None:
        return _as_result(_call(scan_text, text, file_name=file_name), "Config scanner")
    scan_file = _resolve("config_scan_file")
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / (Path(file_name).name or "pasted_content")
        path.write_text(text, encoding="utf-8")
        return _as_result(scan_file(str(path)), "Config scanner")


def run_url_scan(url: str) -> dict[str, Any]:
    started = time.perf_counter()
    result = _as_result(_resolve("url_scan")(url), "URL analyzer")
    result.setdefault("scan_time_ms", (time.perf_counter() - started) * 1000.0)
    return result


def run_eml_scan(path: str) -> dict[str, Any]:
    started = time.perf_counter()
    result = _as_result(_resolve("eml_scan")(path), "Email analyzer")
    result.setdefault("scan_time_ms", (time.perf_counter() - started) * 1000.0)
    return result


def prepare_model() -> float:
    """Load the phishing model, training it on first run. Returns seconds taken."""
    started = time.perf_counter()
    _resolve("model_setup")()
    return time.perf_counter() - started


def export_pdf(kind: str, result: Mapping[str, Any], path: str) -> str:
    role = "pdf_config" if kind == "config" else "pdf_phish"
    _resolve(role)(dict(result), path)
    return path


def init_history() -> None:
    fn = _resolve("history_init", required=False)
    if fn is not None:
        fn()


def save_history(module: str, target: str, score: Any, verdict: str, findings_count: int) -> None:
    fn = _resolve("history_add")
    values = {
        "module": module, "target": target, "score": score,
        "verdict": verdict, "findings_count": findings_count,
    }
    try:
        _call(fn, **values)
    except TypeError:
        fn(module, target, score, verdict, findings_count)


def load_history() -> list[dict[str, Any]]:
    rows = _resolve("history_list")()
    normalised: list[dict[str, Any]] = []
    for row in rows or []:
        if isinstance(row, Mapping) or hasattr(row, "keys"):
            normalised.append(dict(row))
        else:
            normalised.append(dict(zip(_HISTORY_COLUMNS[-len(row):], row)))
    return normalised


# --------------------------------------------------------------------------
# Threads
# --------------------------------------------------------------------------

class _Worker(QThread):
    """Base class: runs ``_execute`` off the GUI thread and reports failures."""

    failed = pyqtSignal(str)

    def run(self) -> None:
        try:
            self._execute()
        except Exception as exc:  # noqa: BLE001 - surfaced to the user inline
            self.failed.emit(describe_error(exc))

    def _execute(self) -> None:
        raise NotImplementedError


class ConfigScanWorker(_Worker):
    succeeded = pyqtSignal(dict)

    def __init__(self, text: str, file_name: str, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._text = text
        self._file_name = file_name

    def _execute(self) -> None:
        self.succeeded.emit(run_config_scan(self._text, self._file_name))


class PhishUrlWorker(_Worker):
    succeeded = pyqtSignal(dict)

    def __init__(self, url: str, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._url = url

    def _execute(self) -> None:
        self.succeeded.emit(run_url_scan(self._url))


class PhishEmlWorker(_Worker):
    succeeded = pyqtSignal(dict)

    def __init__(self, path: str, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._path = path

    def _execute(self) -> None:
        self.succeeded.emit(run_eml_scan(self._path))


class ModelTrainWorker(_Worker):
    """First-run model preparation. Emits the elapsed time in seconds."""

    succeeded = pyqtSignal(float)

    def _execute(self) -> None:
        self.succeeded.emit(prepare_model())


class PdfExportWorker(_Worker):
    """Writes a PDF report. Emits the output path."""

    succeeded = pyqtSignal(str)

    def __init__(
        self, kind: str, result: Mapping[str, Any], path: str, parent: QObject | None = None
    ) -> None:
        super().__init__(parent)
        self._kind = kind
        self._result = dict(result)
        self._path = path

    def _execute(self) -> None:
        self.succeeded.emit(export_pdf(self._kind, self._result, self._path))


class WorkerRegistry(QObject):
    """Keeps running workers referenced until they finish, then releases them."""

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._active: set[QThread] = set()

    def start(self, worker: QThread) -> None:
        self._active.add(worker)
        worker.finished.connect(self._reap)
        worker.start()

    def _reap(self) -> None:
        worker = self.sender()
        if isinstance(worker, QThread):
            worker.wait()
            self._active.discard(worker)
            worker.deleteLater()

    def wait_all(self, timeout_ms: int = 3000) -> None:
        for worker in list(self._active):
            worker.wait(timeout_ms)
