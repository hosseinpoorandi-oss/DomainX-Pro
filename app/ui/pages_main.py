"""Dashboard, Domain, DNS, SSL, Technology and Hosting pages."""
from __future__ import annotations

import json

from PySide6.QtWidgets import (QComboBox, QGridLayout, QHBoxLayout, QLineEdit, QPlainTextEdit, QTabWidget, QVBoxLayout, QWidget)

from app.core import presenters as pr
from app.core.summary import build_summary
from app.services import dns_service
from app.ui.base import BasePage, scroll_wrap
from app.widgets.common import DataTable, StatCard, copy_text, info, label, make_button, save_rows, warn
from app.workers.workers import FuncWorker, start_worker


class DashboardPage(BasePage):
    ORDER = ["domain", "ipv4", "ipv6", "website", "http", "resp", "dns", "ssl", "ssl_exp", "dom_exp", "host", "server", "cdn", "reg"]

    def __init__(self, win) -> None:
        super().__init__("Dashboard", "Overview of the most important results for the analysed domain.")
        self.cards: dict[str, StatCard] = {}
        grid_host = QWidget()
        grid = QGridLayout(grid_host)
        grid.setSpacing(12)
        labels = {"domain": "Domain Name", "ipv4": "Primary IPv4 Address", "ipv6": "IPv6 Address", "website": "Website Status", "http": "HTTP Status Code",
                  "resp": "Response Time", "dns": "DNS Resolution Time", "ssl": "SSL Status", "ssl_exp": "SSL Expiration", "dom_exp": "Domain Expiration",
                  "host": "Hosting Provider", "server": "Detected Web Server", "cdn": "CDN Detection", "reg": "Domain Registration Status"}
        for i, key in enumerate(self.ORDER):
            card = StatCard(labels[key])
            card.set_value("-", "unknown")
            self.cards[key] = card
            grid.addWidget(card, i // 4, i % 4)
        for c in range(4):
            grid.setColumnStretch(c, 1)
        self.hint = label("Enter a domain name in the top bar and click ANALYZE DOMAIN. Legend: green = healthy, yellow = warning, red = problem, gray = unknown.", "Note")
        self.source = label("Response and DNS times are measured from this computer's network. Double-click a card to copy its value.", "Muted")
        self.body.addWidget(self.hint)
        self.body.addWidget(scroll_wrap(grid_host), 1)
        self.body.addWidget(self.source)

    def update_result(self, result: dict) -> None:
        if not result:
            return
        cards = build_summary(result)
        for key, card in self.cards.items():
            c = cards[key]
            card.set_value(c["value"], c["level"], c["timestamp"])
        self.hint.setText(f"Analysis started: {result.get('timestamp', '-')}")


class DomainPage(BasePage):
    def __init__(self, win) -> None:
        super().__init__("Domain Intelligence", "Public registration data from RDAP (primary) with WHOIS fallback.")
        self.win = win
        self.table = DataTable(["Field", "Value"])
        self.status = label("", "Note")
        bar = QHBoxLayout()
        copy_btn, exp_btn = make_button("Copy All"), make_button("Export")
        copy_btn.clicked.connect(lambda: copy_text(self.table.all_text()))
        exp_btn.clicked.connect(lambda: save_rows(self, ["Field", "Value"], self.table.rows(), "domain-intelligence.csv", win.settings.get("export_dir")))
        bar.addWidget(copy_btn)
        bar.addWidget(exp_btn)
        bar.addStretch()
        self.body.addLayout(bar)
        self.body.addWidget(self.table, 1)
        self.body.addWidget(self.status)

    def update_result(self, result: dict) -> None:
        d = (result or {}).get("sections", {}).get("domain")
        if not d:
            return
        self.table.set_rows([list(r) for r in pr.domain_rows(d)])
        msg = d.get("note") or ""
        if d.get("error"):
            msg = f"Registration data could not be retrieved: {d['error']}. " + msg
        self.status.setText(msg + " Ownership details are often private; nothing is inferred when data is redacted.")


class DNSPage(BasePage):
    def __init__(self, win) -> None:
        super().__init__("DNS Explorer", "Query DNS records with a resolver of your choice.")
        self.win, self.dns, self.worker = win, None, None
        s = win.settings
        bar = QHBoxLayout()
        self.resolver = QComboBox()
        self.resolver.addItems(list(dns_service.RESOLVER_PRESETS))
        self.resolver.setCurrentText(s.get("resolver"))
        self.custom = QLineEdit(s.get("custom_resolver"))
        self.custom.setPlaceholderText("Custom resolver IP, e.g. 9.9.9.9")
        self.selectors = QLineEdit(s.get("dkim_selectors"))
        self.selectors.setPlaceholderText("DKIM selectors (comma separated)")
        self.refresh_btn = make_button("Refresh Records", True)
        self.refresh_btn.clicked.connect(self.refresh)
        for w in (self.resolver, self.custom, self.selectors, self.refresh_btn):
            bar.addWidget(w)
        bar2 = QHBoxLayout()
        b_rec, b_all, b_exp = make_button("Copy DNS Record"), make_button("Copy All Results"), make_button("Export DNS Results")
        b_rec.clicked.connect(self.copy_record)
        b_all.clicked.connect(self.copy_all)
        b_exp.clicked.connect(self.export)
        for b in (b_rec, b_all, b_exp):
            bar2.addWidget(b)
        bar2.addStretch()
        self.tabs = QTabWidget()
        self.tables: dict[str, DataTable] = {}
        self.infos = {}
        for t in dns_service.RECORD_TYPES + ["PTR"]:
            page = QWidget()
            lay = QVBoxLayout(page)
            self.infos[t] = label("No data yet.", "Muted")
            self.tables[t] = DataTable(["Record Value", "TTL"])
            lay.addWidget(self.infos[t])
            lay.addWidget(self.tables[t])
            self.tabs.addTab(page, t)
        self.email = QPlainTextEdit()
        self.email.setReadOnly(True)
        self.tabs.addTab(self.email, "Email Auth & DNSSEC")
        self.body.addLayout(bar)
        self.body.addLayout(bar2)
        self.body.addWidget(self.tabs, 1)

    def refresh(self) -> None:
        domain = self.win.get_domain()
        if not domain:
            return
        name, custom, timeout = self.resolver.currentText(), self.custom.text(), float(self.win.settings.get("connect_timeout"))
        sels = [x.strip() for x in self.selectors.text().split(",") if x.strip()]

        def job(cancel=None, emit=None):
            return dns_service.lookup_all(domain, name, custom, timeout, sels)

        self.refresh_btn.setEnabled(False)
        self.refresh_btn.setText("Querying...")
        self.worker = FuncWorker(job)
        self.worker.result.connect(self._done)
        self.worker.error.connect(self._failed)
        start_worker(self.worker)

    def _reset(self) -> None:
        self.refresh_btn.setEnabled(True)
        self.refresh_btn.setText("Refresh Records")

    def _failed(self, msg: str) -> None:
        self._reset()
        warn(self, "DNS query failed", msg)

    def _done(self, data: dict) -> None:
        self._reset()
        self.win.store_section("dns", data)
        self.show_dns(data)

    def update_result(self, result: dict) -> None:
        d = (result or {}).get("sections", {}).get("dns")
        if d and d is not self.dns and not d.get("error"):
            self.show_dns(d)

    def show_dns(self, dns: dict) -> None:
        self.dns = dns
        results = dict(dns["records"])
        ptr_records = [rec for p in dns["ptr"] for rec in p["records"]]
        results["PTR"] = {"records": ptr_records, "duration_ms": sum(p["duration_ms"] for p in dns["ptr"]), "resolver": dns["resolver"],
                          "timestamp": dns["timestamp"], "error": None if dns["ptr"] else "No IP addresses to look up (PTR applies to resolved addresses)"}
        for i, t in enumerate(dns_service.RECORD_TYPES + ["PTR"]):
            res = results[t]
            n = len(res["records"])
            self.tabs.setTabText(i, f"{t} ({n})" if n else t)
            status = res["error"] or (f"{n} record(s)" if n else "No records of this type")
            self.infos[t].setText(f"{status}  |  {res['duration_ms']} ms  |  {res['resolver']}  |  {res['timestamp']}")
            self.tables[t].set_rows([[r["value"], r.get("ttl", "")] for r in res["records"]])
        ea, ds = dns["email_auth"], dns["dnssec"]
        lines = ["SPF:   " + (ea["spf"]["value"] or "not found"),
                 "DMARC: " + (ea["dmarc"]["value"] or "not found") + (f"  (policy: {ea['dmarc']['policy']})" if ea["dmarc"]["policy"] else ""), ""]
        lines += [f"DKIM [{d['selector']}]: " + ("found" if d["present"] else "not found") for d in ea["dkim"]]
        lines += [ea["dkim_note"], "", "DNSSEC: " + ds["explanation"]]
        self.email.setPlainText("\n".join(lines))

    def _all_rows(self) -> list[list]:
        return pr.dns_rows({"records": (self.dns or {}).get("records", {}), "ptr": (self.dns or {}).get("ptr", [])})

    def copy_record(self) -> None:
        w = self.tabs.currentWidget()
        table = w.findChild(DataTable) if w else None
        if table:
            copy_text(table.selected_text() or table.all_text())

    def copy_all(self) -> None:
        rows = self._all_rows()
        if not rows:
            return info(self, "Nothing to copy", "Run an analysis or refresh the records first.")
        copy_text("\n".join("\t".join(map(str, r)) for r in rows))

    def export(self) -> None:
        rows = self._all_rows()
        if not rows:
            return info(self, "Nothing to export", "Run an analysis or refresh the records first.")
        save_rows(self, ["Type", "Value", "TTL", "Query Time", "Resolver", "Timestamp"], rows, "dns-results.csv", self.win.settings.get("export_dir"))


class SSLPage(BasePage):
    FIELDS = [("https", "HTTPS Availability"), ("tls", "TLS Version"), ("subject", "Certificate Subject"), ("issuer", "Certificate Issuer"),
              ("from", "Valid From"), ("until", "Valid Until"), ("days", "Days Until Expiration"), ("host", "Hostname Match"),
              ("chain", "Chain Verification"), ("fp", "SHA-256 Fingerprint"), ("alpn", "Negotiated Protocol"), ("redirect", "HTTP to HTTPS Redirect")]
    HEADERS = ["HSTS", "Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy"]

    def __init__(self, win) -> None:
        super().__init__("SSL & Security", "Public TLS configuration and a few security headers. This is not a vulnerability scan.")
        host = QWidget()
        grid = QGridLayout(host)
        grid.setSpacing(12)
        self.cards = {k: StatCard(t) for k, t in self.FIELDS}
        self.hcards = {h: StatCard(h) for h in self.HEADERS}
        for i, card in enumerate(list(self.cards.values()) + list(self.hcards.values())):
            grid.addWidget(card, i // 3, i % 3)
        for c in range(3):
            grid.setColumnStretch(c, 1)
        self.note = label("These checks only inspect the certificate and response headers. They do not measure the overall security of the website.", "Note")
        self.body.addWidget(scroll_wrap(host), 1)
        self.body.addWidget(self.note)

    def update_result(self, result: dict) -> None:
        s = (result or {}).get("sections", {})
        ssl_, sec, red = s.get("ssl"), s.get("security"), s.get("redirect")
        if ssl_:
            ts, c = ssl_.get("timestamp"), self.cards
            if ssl_.get("error") and not ssl_.get("https_available"):
                c["https"].set_value("Unavailable", "bad", ts)
                c["tls"].set_value(ssl_["error"], "unknown", ts)
            else:
                lvl = ssl_.get("status", "unknown")
                c["https"].set_value("Available", "ok", ts)
                c["tls"].set_value(ssl_.get("tls_version") or "-", "ok", ts)
                c["subject"].set_value(ssl_.get("subject", "-"), "unknown", ts)
                c["issuer"].set_value(ssl_.get("issuer", "-"), "unknown", ts)
                c["from"].set_value(ssl_.get("valid_from", "-"), "unknown", ts)
                c["until"].set_value(ssl_.get("valid_until", "-"), lvl if lvl != "unknown" else "unknown", ts)
                d = ssl_.get("days_left")
                c["days"].set_value(d if d is not None else "-", "bad" if d is not None and d < 0 else "warn" if d is not None and d <= 30 else "ok" if d is not None else "unknown", ts)
                c["host"].set_value("Yes" if ssl_.get("hostname_match") else "No", "ok" if ssl_.get("hostname_match") else "bad", ts)
                ok = ssl_.get("chain_verified")
                c["chain"].set_value("Verified by the system trust store" if ok else f"Not verified: {ssl_.get('chain_error')}", "ok" if ok else "bad", ts)
                c["fp"].set_value(ssl_.get("fingerprint_sha256", "-"), "unknown", ts)
                c["alpn"].set_value(ssl_.get("alpn") or "Not negotiated", "unknown", ts)
        if red:
            if red.get("error"):
                self.cards["redirect"].set_value(f"Check failed: {red['error']}", "unknown", red["timestamp"])
            else:
                self.cards["redirect"].set_value("Redirects to HTTPS" if red["redirects_to_https"] else f"No HTTPS redirect (HTTP {red['status']})",
                                                 "ok" if red["redirects_to_https"] else "warn", red["timestamp"])
        if sec:
            for h in sec["headers"]:
                self.hcards[h["name"]].set_value("Present" if h["present"] else "Not set", h["level"], sec["timestamp"])
                self.hcards[h["name"]].sub.setText(h["note"])
                self.hcards[h["name"]].setToolTip((h["value"] or h["note"])[:400])


class TechPage(BasePage):
    COLUMNS = ["Technology", "Category", "Status", "Confidence", "Evidence"]

    def __init__(self, win) -> None:
        super().__init__("Technology Detector", "Fingerprinting from public headers, markup, asset URLs and cookies. Only lightweight requests are used.")
        self.win = win
        self.table = DataTable(self.COLUMNS)
        self.note = label("", "Note")
        bar = QHBoxLayout()
        exp = make_button("Export")
        exp.clicked.connect(lambda: save_rows(self, self.COLUMNS, self.table.rows(), "technologies.csv", win.settings.get("export_dir")))
        bar.addWidget(exp)
        bar.addStretch()
        self.body.addLayout(bar)
        self.body.addWidget(self.table, 1)
        self.body.addWidget(self.note)

    def update_result(self, result: dict) -> None:
        t = (result or {}).get("sections", {}).get("tech")
        if not t:
            return
        rows = [[x["name"], x["category"], x["status"], x["confidence"], x["evidence"]] for x in t["technologies"]]
        rows += [["Not Detected", c, "Not Detected", "-", "No matching public signatures"] for c in t["not_detected_categories"]]
        self.table.set_rows(rows)
        self.note.setText(t["note"] + " 'Detected' = strong evidence, 'Likely' = weak evidence only.")


class HostingPage(BasePage):
    def __init__(self, win) -> None:
        super().__init__("Hosting Intelligence", "Publicly discoverable infrastructure: IP addresses, ASN, geolocation and provider roles.")
        self.ips = DataTable(pr.HOSTING_COLUMNS)
        self.roles = DataTable(["Role", "Provider"])
        self.ns = label("", "Muted")
        self.note = label("", "Note")
        self.body.addWidget(label("Resolved IP addresses", "SectionTitle"))
        self.body.addWidget(self.ips, 3)
        self.body.addWidget(label("Provider roles", "SectionTitle"))
        self.body.addWidget(self.roles, 2)
        self.body.addWidget(self.ns)
        self.body.addWidget(self.note)

    def update_result(self, result: dict) -> None:
        h = (result or {}).get("sections", {}).get("hosting")
        if not h:
            return
        self.ips.set_rows(pr.hosting_ip_rows(h))
        self.roles.set_rows([[k, v] for k, v in h.get("roles", {}).items()])
        self.ns.setText("Nameservers: " + (", ".join(h.get("nameservers", [])) or "Not Available") +
                        ("" if not h.get("error") else f"   |   {h['error']}"))
        self.note.setText(h["note"] + " Geolocation is approximate and comes from the free ipwho.is service (ASN data falls back to Team Cymru DNS).")
