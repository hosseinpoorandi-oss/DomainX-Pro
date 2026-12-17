"""Network, Performance, Reports, History, Settings and About pages."""
from __future__ import annotations

import os
from pathlib import Path

import pyqtgraph as pg
from PySide6.QtCore import Qt, QUrl, Signal
from PySide6.QtGui import QDesktopServices, QPageLayout, QPageSize, QPdfWriter, QTextDocument
from PySide6.QtCore import QMarginsF
from PySide6.QtWidgets import (QCheckBox, QComboBox, QDoubleSpinBox, QFileDialog, QFrame, QGridLayout, QHBoxLayout, QLineEdit,
                               QPlainTextEdit, QSpinBox, QVBoxLayout, QWidget)

from app.core.paths import APP_NAME, APP_VERSION, TAGLINE
from app.database.db import STATUS_FILTERS
from app.reports import exporter
from app.services import network_service as net, perf_service
from app.services.dns_service import RESOLVER_PRESETS
from app.themes.theme import palette
from app.ui.base import BasePage, scroll_wrap
from app.utils.dates import now_iso
from app.widgets.common import DataTable, StatCard, copy_text, info, label, make_button, save_rows, warn
from app.workers.workers import FuncWorker, start_worker


def style_plot(plot: pg.PlotWidget, theme: str, left: str, bottom: str) -> None:
    p = palette(theme)
    plot.setBackground(p["plot"])
    plot.showGrid(x=True, y=True, alpha=0.18)
    for axis in ("left", "bottom"):
        plot.getAxis(axis).setPen(p["muted"])
        plot.getAxis(axis).setTextPen(p["muted"])
    plot.setLabel("left", left, color=p["muted"])
    plot.setLabel("bottom", bottom, color=p["muted"])


class NetworkPage(BasePage):
    def __init__(self, win) -> None:
        super().__init__("Network Diagnostics", "Bounded, real diagnostics. " + net.ICMP_NOTE)
        self.win, self.worker, self.samples = win, None, []
        s = win.settings
        bar = QGridLayout()
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(443)
        self.port.setPrefix("TCP port ")
        tests = [("DNS Lookup", lambda: self.run(net.dns_lookup, win.settings.get("resolver"), win.settings.get("custom_resolver"), float(win.settings.get("connect_timeout")))),
                 ("Reverse DNS", lambda: self.run(net.reverse_dns, win.settings.get("resolver"), win.settings.get("custom_resolver"), float(win.settings.get("connect_timeout")))),
                 ("Ping (ICMP)", lambda: self.run(net.ping_host, int(win.settings.get("attempts")), float(win.settings.get("connect_timeout")), plot=True)),
                 ("Traceroute", lambda: self.run(net.traceroute, 20)),
                 ("HTTP Test", lambda: self.run(net.http_test, "http", float(win.settings.get("http_timeout")))),
                 ("HTTPS Test", lambda: self.run(net.http_test, "https", float(win.settings.get("http_timeout")))),
                 ("TCP Test", lambda: self.run(net.tcp_test, self.port.value(), int(win.settings.get("attempts")), float(win.settings.get("connect_timeout")), plot=True)),
                 ("IPv4 / IPv6", lambda: self.run(net.ip_connectivity, self.port.value(), float(win.settings.get("connect_timeout"))))]
        self.buttons = []
        for i, (text, fn) in enumerate(tests):
            b = make_button(text)
            b.clicked.connect(fn)
            self.buttons.append(b)
            bar.addWidget(b, i // 4, i % 4)
        self.cancel_btn = make_button("Cancel Test")
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(lambda: self.worker and self.worker.cancel())
        bar.addWidget(self.port, 2, 0)
        bar.addWidget(self.cancel_btn, 2, 1)
        stats = QHBoxLayout()
        self.cards = {k: StatCard(k, copyable=False) for k in ("Minimum Latency", "Average Latency", "Maximum Latency", "Jitter", "Packet Loss", "Attempts", "Test Duration")}
        for c in self.cards.values():
            c.setMinimumHeight(78)
            stats.addWidget(c)
        self.plot = pg.PlotWidget()
        self.plot.setMinimumHeight(170)
        style_plot(self.plot, s.get("theme"), "Latency (ms)", "Sample #")
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setPlaceholderText("Test output appears here.")
        self.body.addLayout(bar)
        self.body.addLayout(stats)
        self.body.addWidget(self.plot, 2)
        self.body.addWidget(self.log, 3)

    def apply_theme(self, theme: str) -> None:
        style_plot(self.plot, theme, "Latency (ms)", "Sample #")
        self._draw()

    def run(self, fn, *args, plot: bool = False) -> None:
        domain = self.win.get_domain()
        if not domain or (self.worker and self.worker.isRunning()):
            return
        self._busy(True)
        self.log.appendPlainText(f"\n--- {now_iso()} ---")
        self.samples = []
        self.worker = FuncWorker(fn, domain, *args)
        self.worker.result.connect(lambda r: self._done(r, plot))
        self.worker.error.connect(lambda m: (self._busy(False), self.log.appendPlainText(f"Error: {m}")))
        self.worker.update.connect(self._live)
        start_worker(self.worker)

    def _busy(self, busy: bool) -> None:
        for b in self.buttons:
            b.setEnabled(not busy)
        self.cancel_btn.setEnabled(busy)

    def _live(self, value) -> None:
        if isinstance(value, (int, float)):
            self.samples.append(value)
            self._draw()

    def _draw(self) -> None:
        self.plot.clear()
        if self.samples:
            self.plot.plot(list(range(1, len(self.samples) + 1)), self.samples, pen=pg.mkPen("#22d3ee", width=2), symbol="o", symbolBrush="#3b82f6")

    def _done(self, result: dict, plot: bool) -> None:
        self._busy(False)
        if result.get("error"):
            self.log.appendPlainText("Error: " + result["error"])
        self.log.appendPlainText("\n".join(result.get("lines", [])))
        if result.get("note"):
            self.log.appendPlainText(result["note"])
        st = result.get("stats")
        if st:
            self.samples = result.get("samples", self.samples)
            self._draw()
            f = lambda v, u=" ms": f"{v}{u}" if v is not None else "n/a"  # noqa: E731
            self.cards["Minimum Latency"].set_value(f(st["min"]), "unknown")
            self.cards["Average Latency"].set_value(f(st["avg"]), "unknown")
            self.cards["Maximum Latency"].set_value(f(st["max"]), "unknown")
            self.cards["Jitter"].set_value(f(st["jitter"]), "unknown")
            loss = st["loss_pct"]
            self.cards["Packet Loss"].set_value(f(loss, " %"), "unknown" if loss is None else "ok" if loss == 0 else "warn" if loss < 50 else "bad")
            self.cards["Attempts"].set_value(f"{st['received']} / {st['sent']} succeeded", "unknown")
            self.cards["Test Duration"].set_value(f(result.get("duration_s"), " s"), "unknown")
        self.win.store_section("network_" + result.get("kind", "test").lower().replace(" ", "_"), {k: v for k, v in result.items() if k != "raw"})


class PerformancePage(BasePage):
    COLS = ["#", "DNS ms", "TCP ms", "TLS ms", "TTFB ms", "Response ms", "Total ms", "Size (B)", "Status", "Redirects"]

    def __init__(self, win) -> None:
        super().__init__("Performance Monitor", perf_service.SOURCE_LABEL + " Conservative limits apply; this is not a load test.")
        self.win, self.worker, self.samples = win, None, []
        bar = QHBoxLayout()
        self.count = QSpinBox(); self.count.setRange(1, 20); self.count.setValue(5); self.count.setPrefix("Requests: ")
        self.timeout = QDoubleSpinBox(); self.timeout.setRange(1, 30); self.timeout.setValue(10); self.timeout.setPrefix("Timeout: "); self.timeout.setSuffix(" s")
        self.delay = QDoubleSpinBox(); self.delay.setRange(0.5, 10); self.delay.setValue(1.0); self.delay.setSingleStep(0.5); self.delay.setPrefix("Delay: "); self.delay.setSuffix(" s")
        self.start_btn, self.stop_btn = make_button("Start Test", True), make_button("Stop")
        self.stop_btn.setEnabled(False)
        self.start_btn.clicked.connect(self.start)
        self.stop_btn.clicked.connect(lambda: self.worker and self.worker.cancel())
        for w in (self.count, self.timeout, self.delay, self.start_btn, self.stop_btn):
            bar.addWidget(w)
        bar.addStretch()
        cards = QHBoxLayout()
        self.cards = {k: StatCard(k, copyable=False) for k in ("Avg TTFB", "Min Response", "Max Response", "Avg Response", "Jitter", "Success")}
        for c in self.cards.values():
            c.setMinimumHeight(78)
            cards.addWidget(c)
        plots = QHBoxLayout()
        t = win.settings.get("theme")
        self.p1, self.p2 = pg.PlotWidget(), pg.PlotWidget()
        style_plot(self.p1, t, "Latency (ms)", "Request #")
        style_plot(self.p2, t, "Response time (ms)", "Request #")
        self.p1.setTitle("Latency: TCP connect / TLS handshake / TTFB")
        self.p2.setTitle("Response time history")
        plots.addWidget(self.p1)
        plots.addWidget(self.p2)
        self.table = DataTable(self.COLS)
        self.body.addLayout(bar)
        self.body.addLayout(cards)
        self.body.addLayout(plots, 3)
        self.body.addWidget(self.table, 2)

    def apply_theme(self, theme: str) -> None:
        style_plot(self.p1, theme, "Latency (ms)", "Request #")
        style_plot(self.p2, theme, "Response time (ms)", "Request #")
        self._render()

    def start(self) -> None:
        domain = self.win.get_domain()
        if not domain or (self.worker and self.worker.isRunning()):
            return
        self.samples = []
        self._render()
        self.start_btn.setEnabled(False); self.stop_btn.setEnabled(True)
        self.worker = FuncWorker(perf_service.run_performance, domain, self.count.value(), self.timeout.value(), self.delay.value())
        self.worker.update.connect(self._sample)
        self.worker.result.connect(self._done)
        self.worker.error.connect(lambda m: (self._reset(), warn(self, "Performance test failed", m)))
        start_worker(self.worker)

    def _reset(self) -> None:
        self.start_btn.setEnabled(True); self.stop_btn.setEnabled(False)

    def _sample(self, s: dict) -> None:
        self.samples.append(s)
        self._render()

    def _render(self) -> None:
        S = self.samples
        self.table.set_rows([[s["n"], s["dns_ms"], s["tcp_ms"], s["tls_ms"], s["ttfb_ms"], s["response_ms"], s["total_ms"], s["size_bytes"], s["status"] or (s["error"] or "failed"), s["redirects"]] for s in S])
        self.p1.clear(); self.p2.clear()
        xs = [s["n"] for s in S]
        for key, color in (("tcp_ms", "#22d3ee"), ("tls_ms", "#8b5cf6"), ("ttfb_ms", "#3b82f6")):
            pts = [(s["n"], s[key]) for s in S if s[key] is not None]
            if pts:
                self.p1.plot([p[0] for p in pts], [p[1] for p in pts], pen=pg.mkPen(color, width=2), symbol="o", symbolBrush=color, name=key)
        pts = [(s["n"], s["response_ms"]) for s in S if s["response_ms"] is not None]
        if pts:
            self.p2.plot([p[0] for p in pts], [p[1] for p in pts], pen=pg.mkPen("#22c55e", width=2), symbol="o", symbolBrush="#22c55e")

    def _done(self, result: dict) -> None:
        self._reset()
        self.win.store_section("performance", result)
        ts, tt = result["ttfb_stats"], result["total_stats"]
        f = lambda v: f"{v} ms" if v is not None else "n/a"  # noqa: E731
        self.cards["Avg TTFB"].set_value(f(ts["avg"]), "unknown")
        self.cards["Min Response"].set_value(f(tt["min"]), "unknown")
        self.cards["Max Response"].set_value(f(tt["max"]), "unknown")
        self.cards["Avg Response"].set_value(f(tt["avg"]), "unknown")
        self.cards["Jitter"].set_value(f(tt["jitter"]), "unknown")
        ok, total = result["successful"], result["total"]
        self.cards["Success"].set_value(f"{ok} / {total} requests", "unknown" if total == 0 else "ok" if ok == total else "warn" if ok else "bad", result["timestamp"])


class ReportsPage(BasePage):
    def __init__(self, win) -> None:
        super().__init__("Reports", "Export the current analysis. Only measured data is included; sections that were not collected are marked as such.")
        self.win = win
        bar = QHBoxLayout()
        self.fmt = QComboBox(); self.fmt.addItems(["PDF", "JSON", "CSV", "TXT"])
        export, open_dir, copy_s = make_button("Export Report", True), make_button("Open Report Folder"), make_button("Copy Summary")
        export.clicked.connect(self.export)
        open_dir.clicked.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(self.win.settings.get("export_dir"))))
        copy_s.clicked.connect(self.copy_summary)
        for w in (self.fmt, export, open_dir, copy_s):
            bar.addWidget(w)
        bar.addStretch()
        self.status = label("", "Muted")
        self.preview = QPlainTextEdit(); self.preview.setReadOnly(True)
        self.body.addLayout(bar)
        self.body.addWidget(self.status)
        self.body.addWidget(self.preview, 1)

    def update_result(self, result: dict) -> None:
        if result and result.get("sections"):
            self.preview.setPlainText(exporter.to_text(result))

    def _result(self):
        r = self.win.result
        if not r or not r.get("sections"):
            info(self, "No analysis available", "Run an analysis first.")
            return None
        return r

    def copy_summary(self) -> None:
        r = self._result()
        if r:
            copy_text(exporter.summary_text(r))
            self.status.setText("Summary copied to the clipboard.")

    def export(self) -> None:
        r = self._result()
        if not r:
            return
        kind = self.fmt.currentText()
        ext = kind.lower()
        stamp = now_iso().replace(":", "").replace(" ", "_").replace("UTC", "").strip("_")
        default = str(Path(self.win.settings.get("export_dir")) / f"DomainX-{r['domain']}-{stamp}.{ext}")
        path, _ = QFileDialog.getSaveFileName(self, "Export Report", default, f"{kind} (*.{ext})")
        if not path:
            return
        try:
            if kind == "PDF":
                doc = QTextDocument()
                doc.setHtml(exporter.to_html(r))
                writer = QPdfWriter(path)
                writer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
                writer.setPageMargins(QMarginsF(14, 14, 14, 14), QPageLayout.Unit.Millimeter)
                writer.setTitle(f"{APP_NAME} report - {r['domain']}")
                (getattr(doc, "print_", None) or doc.print)(writer)
            else:
                content = {"JSON": exporter.to_json, "CSV": exporter.to_csv, "TXT": exporter.to_text}[kind](r)
                Path(path).write_text(content, encoding="utf-8", newline="")
        except OSError as exc:
            return warn(self, "Export failed", f"The report could not be written: {exc}")
        self.status.setText(f"Report exported to: {path}")


class HistoryPage(BasePage):
    open_requested = Signal(object)
    COLS = ["ID", "Domain", "Analysis Date", "HTTP Status", "Response (ms)", "SSL Status", "Domain Expiration"]

    def __init__(self, win) -> None:
        super().__init__("History", "Previous analyses stored locally in SQLite. Registrant and contact details are not stored.")
        self.win = win
        bar = QHBoxLayout()
        self.search = QLineEdit(); self.search.setPlaceholderText("Search history by domain...")
        self.filter = QComboBox(); self.filter.addItems(STATUS_FILTERS)
        self.search.textChanged.connect(self.refresh)
        self.filter.currentTextChanged.connect(self.refresh)
        openb, delb, clearb, expb = make_button("Open Analysis"), make_button("Delete Selected"), make_button("Clear History"), make_button("Export History")
        openb.clicked.connect(self.open_selected); delb.clicked.connect(self.delete_selected)
        clearb.clicked.connect(self.clear); expb.clicked.connect(self.export)
        bar.addWidget(self.search, 1); bar.addWidget(self.filter)
        for b in (openb, delb, clearb, expb):
            bar.addWidget(b)
        self.table = DataTable(self.COLS)
        self.table.doubleClicked.connect(lambda _i: self.open_selected())
        self.body.addLayout(bar)
        self.body.addWidget(self.table, 1)
        self.refresh()

    def refresh(self) -> None:
        rows = self.win.db.list(self.search.text(), self.filter.currentText())
        self.table.set_rows([[r["id"], r["domain"], r["analyzed_at"], r["http_status"] if r["http_status"] is not None else "No response",
                              r["response_ms"], r["ssl_status"], r["domain_expiry"]] for r in rows])

    def _selected_ids(self) -> list[int]:
        return [int(self.table.item(r, 0).text()) for r in sorted({i.row() for i in self.table.selectedIndexes()})]

    def open_selected(self) -> None:
        ids = self._selected_ids()
        if not ids:
            return info(self, "Select a record", "Select a history record first.")
        result = self.win.db.get(ids[0])
        if result:
            self.open_requested.emit(result)

    def delete_selected(self) -> None:
        ids = self._selected_ids()
        if ids:
            self.win.db.delete(ids)
            self.refresh()

    def clear(self) -> None:
        from PySide6.QtWidgets import QMessageBox
        if QMessageBox.question(self, "Clear history", "Delete all stored analyses?") == QMessageBox.StandardButton.Yes:
            self.win.db.clear()
            self.refresh()

    def export(self) -> None:
        rows = self.table.rows()
        if rows:
            save_rows(self, self.COLS, rows, "domainx-history.csv", self.win.settings.get("export_dir"))
        else:
            info(self, "Nothing to export", "The history list is empty.")


class SettingsPage(BasePage):
    changed = Signal()

    def __init__(self, win) -> None:
        super().__init__("Settings", "Preferences are saved automatically between launches.")
        self.win = win
        s = win.settings
        self.theme = QComboBox(); self.theme.addItems(["Dark", "Light"]); self.theme.setCurrentText(s.get("theme").capitalize())
        self.resolver = QComboBox(); self.resolver.addItems(list(RESOLVER_PRESETS)); self.resolver.setCurrentText(s.get("resolver"))
        self.custom = QLineEdit(s.get("custom_resolver")); self.custom.setPlaceholderText("e.g. 9.9.9.9, 149.112.112.112")
        self.conn = QDoubleSpinBox(); self.conn.setRange(1, 30); self.conn.setSuffix(" s"); self.conn.setValue(s.get("connect_timeout"))
        self.http = QDoubleSpinBox(); self.http.setRange(2, 60); self.http.setSuffix(" s"); self.http.setValue(s.get("http_timeout"))
        self.attempts = QSpinBox(); self.attempts.setRange(1, net.MAX_ATTEMPTS); self.attempts.setValue(s.get("attempts"))
        self.export_dir = QLineEdit(s.get("export_dir"))
        browse = make_button("Browse...")
        browse.clicked.connect(self._browse)
        self.autosave = QCheckBox("Automatically save every completed analysis to History"); self.autosave.setChecked(s.get("autosave_history"))
        self.dkim = QLineEdit(s.get("dkim_selectors"))
        form = QGridLayout()
        rows = [("Theme", self.theme), ("Default DNS resolver", self.resolver), ("Custom resolver IP(s)", self.custom),
                ("Connection timeout", self.conn), ("HTTP request timeout", self.http), ("Network test attempts", self.attempts),
                ("Default export directory", self.export_dir), ("DKIM selectors to check", self.dkim)]
        for i, (text, w) in enumerate(rows):
            form.addWidget(label(text, wrap=False), i, 0)
            form.addWidget(w, i, 1)
        form.addWidget(browse, 6, 2)
        form.setColumnStretch(1, 1)
        save = make_button("Save Settings", True)
        save.clicked.connect(self.save)
        self.status = label("", "Muted")
        host = QWidget(); lay = QVBoxLayout(host)
        lay.addLayout(form); lay.addWidget(self.autosave); lay.addWidget(save); lay.addWidget(self.status); lay.addStretch()
        self.body.addWidget(scroll_wrap(host))

    def _browse(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Default export directory", self.export_dir.text())
        if d:
            self.export_dir.setText(d)

    def reload_theme(self, theme: str) -> None:
        self.theme.setCurrentText(theme.capitalize())

    def save(self) -> None:
        if self.resolver.currentText() == "Custom Resolver":
            from app.services.dns_service import parse_custom_resolvers
            try:
                parse_custom_resolvers(self.custom.text())
            except ValueError as exc:
                return warn(self, "Invalid resolver", str(exc))
        s = self.win.settings
        for key, value in (("theme", self.theme.currentText().lower()), ("resolver", self.resolver.currentText()), ("custom_resolver", self.custom.text().strip()),
                           ("connect_timeout", float(self.conn.value())), ("http_timeout", float(self.http.value())), ("attempts", int(self.attempts.value())),
                           ("export_dir", self.export_dir.text().strip() or s.get("export_dir")), ("autosave_history", self.autosave.isChecked()),
                           ("dkim_selectors", self.dkim.text().strip())):
            s.set(key, value)
        try:
            s.save()
        except OSError as exc:
            return warn(self, "Settings not saved", f"The settings file could not be written: {exc}")
        self.status.setText("Settings saved.")
        self.changed.emit()


class AboutPage(BasePage):
    BIO = ("Hossein is an Information Technology student at Shahid Bahonar University in Shiraz, Iran.\n\n"
           "He has a background in computer networking and software development, with interests in web technologies, "
           "WordPress development, network infrastructure, cybersecurity, and modern desktop applications.\n\n"
           "He is passionate about creating practical digital tools and exploring innovative software solutions.")
    SITES = [("Khalagh Kadeh", "khalaghst.ir", "https://khalaghst.ir"), ("SEO Irani", "seoirani.ir", "https://seoirani.ir")]

    def __init__(self, win) -> None:
        super().__init__("About Developer", "")
        host = QWidget(); lay = QVBoxLayout(host); lay.setSpacing(14)
        hero = QFrame(); hero.setObjectName("Hero")
        hl = QVBoxLayout(hero); hl.setContentsMargins(28, 24, 28, 24)
        logo = label("DX", "Logo", wrap=False); logo.setFixedSize(56, 56); logo.setAlignment(Qt.AlignmentFlag.AlignCenter)
        name = label("Hossein", "PageTitle", wrap=False); name.setStyleSheet("font-size:30px;font-weight:800;")
        hl.addWidget(logo); hl.addWidget(name); hl.addWidget(label("Information Technology Student  |  Shiraz, Iran", "SectionTitle")); hl.addWidget(label(self.BIO))
        lay.addWidget(hero)
        lay.addWidget(label("PROJECTS & WEBSITES", "SectionTitle"))
        row = QHBoxLayout()
        for title, domain, url in self.SITES:
            card = QFrame(); card.setObjectName("Card")
            cl = QVBoxLayout(card); cl.setContentsMargins(20, 16, 20, 16)
            t = label(title, "CardValue", wrap=False); t.setStyleSheet("font-size:18px;font-weight:700;")
            btn = make_button("OPEN WEBSITE", True)
            btn.clicked.connect(lambda _=False, u=url: QDesktopServices.openUrl(QUrl(u)))
            cl.addWidget(t); cl.addWidget(label(domain, "SectionTitle")); cl.addWidget(label(url, "Muted")); cl.addWidget(btn)
            row.addWidget(card)
        lay.addLayout(row)
        lay.addWidget(label("Developed by Hossein", "PageSub"))
        lay.addWidget(label(f"{APP_NAME}  -  v{APP_VERSION}", "PageSub"))
        lay.addWidget(label(TAGLINE, "PageSub"))
        lay.addStretch()
        self.body.addWidget(scroll_wrap(host))
