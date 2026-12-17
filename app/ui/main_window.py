"""Main application window: top bar, sidebar navigation and page stack."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (QApplication, QButtonGroup, QFrame, QHBoxLayout, QLineEdit, QMainWindow, QMessageBox, QProgressBar,
                               QPushButton, QStackedWidget, QVBoxLayout, QWidget)

from app.core.logging_setup import get_logger
from app.core.paths import APP_NAME, TAGLINE, resource_path
from app.core.settings import Settings
from app.database.db import HistoryDB
from app.themes.theme import build_stylesheet
from app.ui.pages_main import DashboardPage, DNSPage, DomainPage, HostingPage, SSLPage, TechPage
from app.ui.pages_tools import AboutPage, HistoryPage, NetworkPage, PerformancePage, ReportsPage, SettingsPage
from app.utils.validation import ValidationError, normalize_target
from app.widgets.common import PulseDot, label, make_button
from app.workers.workers import AnalysisWorker, shutdown_workers, start_worker

log = get_logger("ui")

NAV = [("Dashboard", "\u25A6"), ("Domain Intelligence", "\u25CE"), ("DNS Explorer", "\u2263"), ("Network Diagnostics", "\u21C4"),
       ("SSL & Security", "\u26BF"), ("Technology Detector", "\u232C"), ("Hosting Intelligence", "\u2601"), ("Performance Monitor", "\u25D4"),
       ("Reports", "\u25A4"), ("History", "\u21BA"), ("Settings", "\u2699"), ("About Developer", "\u24D8")]


class MainWindow(QMainWindow):
    def __init__(self, settings: Settings | None = None, db: HistoryDB | None = None) -> None:
        super().__init__()
        self.settings = settings or Settings()
        self.db = db or HistoryDB()
        self.result: dict = {}
        self.worker: AnalysisWorker | None = None
        self.setWindowTitle(f"{APP_NAME} - {TAGLINE}")
        self.setMinimumSize(1200, 800)
        icon = resource_path("assets/icons/app.png")
        if icon.exists():
            self.setWindowIcon(QIcon(str(icon)))

        root = QWidget(); root.setObjectName("Root")
        self.setCentralWidget(root)
        outer = QVBoxLayout(root); outer.setContentsMargins(0, 0, 0, 0); outer.setSpacing(0)
        outer.addWidget(self._build_top_bar())
        self.progress = QProgressBar(); self.progress.setTextVisible(False); self.progress.setFixedHeight(3); self.progress.setRange(0, 100)
        outer.addWidget(self.progress)
        body = QHBoxLayout(); body.setSpacing(0)
        outer.addLayout(body, 1)

        self.stack = QStackedWidget()
        self.pages = {
            "Dashboard": DashboardPage(self), "Domain Intelligence": DomainPage(self), "DNS Explorer": DNSPage(self),
            "Network Diagnostics": NetworkPage(self), "SSL & Security": SSLPage(self), "Technology Detector": TechPage(self),
            "Hosting Intelligence": HostingPage(self), "Performance Monitor": PerformancePage(self), "Reports": ReportsPage(self),
            "History": HistoryPage(self), "Settings": SettingsPage(self), "About Developer": AboutPage(self),
        }
        body.addWidget(self._build_sidebar())
        for title, _ in NAV:
            self.stack.addWidget(self.pages[title])
        body.addWidget(self.stack, 1)
        self.pages["History"].open_requested.connect(self.load_result)
        self.pages["Settings"].changed.connect(self._settings_changed)
        self.apply_theme(self.settings.get("theme"))
        self.nav_buttons[0].setChecked(True)
        self.set_status("Ready", "unknown")

    # ---------- construction ----------
    def _build_top_bar(self) -> QFrame:
        bar = QFrame(); bar.setObjectName("TopBar"); bar.setFixedHeight(68)
        lay = QHBoxLayout(bar); lay.setContentsMargins(18, 8, 18, 8); lay.setSpacing(12)
        logo = label("DX", "Logo", wrap=False); logo.setFixedSize(42, 42); logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        names = QVBoxLayout(); names.setSpacing(0)
        names.addWidget(label(APP_NAME, "AppName", wrap=False)); names.addWidget(label(TAGLINE, "Tagline", wrap=False))
        self.input = QLineEdit(); self.input.setPlaceholderText("Enter a domain or URL, e.g. example.com or https://example.com")
        self.input.setMinimumWidth(380); self.input.setClearButtonEnabled(True)
        self.input.returnPressed.connect(self.start_analysis)
        self.analyze_btn = make_button("ANALYZE DOMAIN", True); self.analyze_btn.clicked.connect(self.start_analysis)
        self.cancel_btn = make_button("Cancel"); self.cancel_btn.setVisible(False); self.cancel_btn.clicked.connect(self.cancel_analysis)
        self.retry_btn = make_button("Retry"); self.retry_btn.setVisible(False); self.retry_btn.clicked.connect(self.start_analysis)
        self.theme_btn = make_button("\u263E", tip="Toggle dark / light theme"); self.theme_btn.setFixedWidth(42); self.theme_btn.clicked.connect(self.toggle_theme)
        self.dot = PulseDot(); self.status = label("", "Muted", wrap=False); self.status.setMinimumWidth(230)
        lay.addWidget(logo); lay.addLayout(names); lay.addSpacing(16); lay.addWidget(self.input, 1)
        for w in (self.analyze_btn, self.cancel_btn, self.retry_btn, self.theme_btn, self.dot, self.status):
            lay.addWidget(w)
        return bar

    def _build_sidebar(self) -> QFrame:
        side = QFrame(); side.setObjectName("Sidebar"); side.setFixedWidth(230)
        lay = QVBoxLayout(side); lay.setContentsMargins(12, 14, 12, 14); lay.setSpacing(4)
        group = QButtonGroup(self); group.setExclusive(True)
        self.nav_buttons: list[QPushButton] = []
        for i, (title, glyph) in enumerate(NAV):
            btn = QPushButton(f"  {glyph}   {title}"); btn.setObjectName("NavButton"); btn.setCheckable(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _=False, idx=i: self.stack.setCurrentIndex(idx))
            group.addButton(btn); lay.addWidget(btn); self.nav_buttons.append(btn)
        lay.addStretch()
        return side

    # ---------- helpers used by pages ----------
    def get_domain(self) -> str | None:
        try:
            return normalize_target(self.input.text()).domain
        except ValidationError as exc:
            QMessageBox.warning(self, "Invalid input", str(exc))
            return None

    def store_section(self, name: str, data: dict) -> None:
        self.result.setdefault("sections", {})[name] = data
        self.result.setdefault("domain", self.get_domain_silent())

    def get_domain_silent(self) -> str:
        try:
            return normalize_target(self.input.text()).domain
        except ValidationError:
            return ""

    def set_status(self, text: str, level: str, busy: bool = False) -> None:
        self.status.setText(text)
        self.dot.set_state(level, busy)

    def _refresh_pages(self) -> None:
        for page in self.pages.values():
            try:
                page.update_result(self.result)
            except Exception:  # noqa: BLE001 - a rendering problem in one page must not break the others
                log.exception("Page update failed: %s", page.__class__.__name__)

    # ---------- analysis ----------
    def start_analysis(self) -> None:
        if self.worker and self.worker.isRunning():
            return
        try:
            target = normalize_target(self.input.text())
        except ValidationError as exc:
            self.set_status(str(exc), "bad")
            QMessageBox.warning(self, "Invalid input", str(exc))
            return
        self.result = {"app": APP_NAME, "domain": target.domain, "unicode_domain": target.unicode_domain, "sections": {}}
        self.worker = AnalysisWorker(target, dict(self.settings.values))
        self.worker.progress.connect(lambda pct, msg: (self.progress.setValue(pct), self.set_status(msg, "warn", True)))
        self.worker.section.connect(self._on_section)
        self.worker.done.connect(self._on_done)
        self.worker.failed.connect(self._on_failed)
        self.worker.cancelled.connect(self._on_cancelled)
        self._busy(True)
        self.set_status(f"Analyzing {target.domain}...", "warn", True)
        start_worker(self.worker)

    def cancel_analysis(self) -> None:
        if self.worker:
            self.worker.cancel()
            self.set_status("Cancelling...", "warn", True)

    def _busy(self, busy: bool) -> None:
        self.analyze_btn.setEnabled(not busy)
        self.cancel_btn.setVisible(busy)
        self.retry_btn.setVisible(False)
        self.input.setEnabled(not busy)
        if busy:
            self.progress.setValue(0)

    def _on_section(self, name: str, data: dict) -> None:
        self.result.setdefault("sections", {})[name] = data
        self._refresh_pages()

    def _on_done(self, result: dict) -> None:
        keep = {k: v for k, v in self.result.get("sections", {}).items() if k not in result["sections"]}
        self.result = result
        self.result["sections"].update(keep)
        self._busy(False)
        self.progress.setValue(100)
        errors = [k for k, v in result["sections"].items() if isinstance(v, dict) and v.get("error") and k in ("dns", "page", "domain", "ssl", "hosting") and k != "ssl"]
        self.set_status("Analysis complete" + (f" (partial: {', '.join(errors)} reported errors)" if errors else ""), "warn" if errors else "ok")
        self._refresh_pages()
        if self.settings.get("autosave_history"):
            try:
                self.db.add(result)
                self.pages["History"].refresh()
            except Exception:  # noqa: BLE001
                log.exception("History save failed")

    def _on_failed(self, msg: str) -> None:
        self._busy(False)
        self.retry_btn.setVisible(True)
        self.set_status("Analysis failed", "bad")
        QMessageBox.critical(self, "Analysis failed", msg)

    def _on_cancelled(self) -> None:
        self._busy(False)
        self.retry_btn.setVisible(True)
        self.progress.setValue(0)
        self.set_status("Analysis cancelled", "unknown")

    def load_result(self, result: dict) -> None:
        self.result = result
        self.input.setText(result.get("unicode_domain") or result.get("domain", ""))
        self._refresh_pages()
        self.nav_buttons[0].setChecked(True)
        self.stack.setCurrentIndex(0)
        self.set_status(f"Loaded stored analysis from {result.get('timestamp')}", "unknown")

    # ---------- theme ----------
    def apply_theme(self, theme: str) -> None:
        QApplication.instance().setStyleSheet(build_stylesheet(theme))
        self.theme_btn.setText("\u263E" if theme == "dark" else "\u2600")
        for page in self.pages.values():
            page.apply_theme(theme)

    def toggle_theme(self) -> None:
        theme = "light" if self.settings.get("theme") == "dark" else "dark"
        self.settings.set("theme", theme)
        self._save_settings()
        self.pages["Settings"].reload_theme(theme)
        self.apply_theme(theme)

    def _save_settings(self) -> None:
        try:
            self.settings.save()
        except OSError:
            log.warning("Settings could not be saved")

    def _settings_changed(self) -> None:
        self.apply_theme(self.settings.get("theme"))

    def closeEvent(self, event) -> None:
        if self.worker and self.worker.isRunning():
            self.worker.cancel()
        shutdown_workers(6000)
        super().closeEvent(event)
