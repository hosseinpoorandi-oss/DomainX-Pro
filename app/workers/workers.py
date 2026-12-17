"""Qt background workers. Network work never runs on the GUI thread."""
from __future__ import annotations

import threading

from PySide6.QtCore import QThread, Signal

from app.core.analyzer import AnalysisCancelled, run_analysis
from app.core.logging_setup import get_logger

log = get_logger("workers")
_active: set = set()


def start_worker(worker: QThread) -> None:
    """Keep a reference until the thread has finished, then clean it up."""
    _active.add(worker)

    def _cleanup() -> None:
        _active.discard(worker)
        worker.deleteLater()

    worker.finished.connect(_cleanup)
    worker.start()


def shutdown_workers(timeout_ms: int = 5000) -> None:
    for worker in list(_active):
        if hasattr(worker, "cancel"):
            worker.cancel()
    for worker in list(_active):
        worker.wait(timeout_ms)


class AnalysisWorker(QThread):
    progress = Signal(int, str)
    section = Signal(str, object)
    done = Signal(object)
    failed = Signal(str)
    cancelled = Signal()

    def __init__(self, target, cfg: dict) -> None:
        super().__init__()
        self.target, self.cfg = target, cfg
        self._cancel = threading.Event()

    def cancel(self) -> None:
        self._cancel.set()

    def run(self) -> None:
        try:
            result = run_analysis(self.target, self.cfg, self.progress.emit, self.section.emit, self._cancel)
            self.done.emit(result)
        except AnalysisCancelled:
            self.cancelled.emit()
        except Exception as exc:  # noqa: BLE001
            log.exception("Analysis crashed")
            self.failed.emit(f"Unexpected error: {exc.__class__.__name__}: {exc}")


class FuncWorker(QThread):
    """Run fn(*args, cancel=Event, emit=callable) in the background."""
    result = Signal(object)
    update = Signal(object)
    error = Signal(str)

    def __init__(self, fn, *args, **kwargs) -> None:
        super().__init__()
        self.fn, self.args, self.kwargs = fn, args, kwargs
        self.cancel_event = threading.Event()

    def cancel(self) -> None:
        self.cancel_event.set()

    def run(self) -> None:
        try:
            self.result.emit(self.fn(*self.args, cancel=self.cancel_event, emit=self.update.emit, **self.kwargs))
        except Exception as exc:  # noqa: BLE001
            log.warning("Background task failed: %s", exc.__class__.__name__)
            self.error.emit(f"{exc.__class__.__name__}: {exc}")
