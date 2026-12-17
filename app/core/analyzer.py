"""Analysis orchestrator. Pure Python (no Qt) so it can be tested and reused."""
from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

from app.core.logging_setup import get_logger
from app.core.paths import APP_NAME, APP_VERSION
from app.services import dns_service, http_service, hosting_service, rdap_service, ssl_service, tech_service
from app.utils.dates import now_iso
from app.utils.validation import Target

log = get_logger("analyzer")
SECTION_LABELS = {"dns": "DNS records", "page": "HTTP request", "domain": "domain registration", "ssl": "TLS certificate",
                  "redirect": "HTTPS redirect check", "tech": "technology detection", "security": "security headers", "hosting": "hosting intelligence"}
TOTAL_STEPS = len(SECTION_LABELS)


class AnalysisCancelled(Exception):
    pass


def _safe(name: str, fn):
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001 - a failing section must not abort the analysis
        log.warning("Section %s failed: %s", name, exc.__class__.__name__)
        return {"error": f"The {SECTION_LABELS[name]} step failed: {exc.__class__.__name__}: {exc}", "timestamp": now_iso()}


def fetch_with_fallback(target: Target, timeout: float) -> dict:
    page = http_service.fetch_page(target.url, timeout)
    if page["status"] is None and target.scheme == "https":
        alt = http_service.fetch_page(f"http://{target.domain}{target.path}", timeout)
        if alt["status"] is not None:
            alt["note"] = f"The HTTPS request failed ({page['error']}); the analysis used HTTP instead."
            return alt
    return page


def run_analysis(target: Target, cfg: dict, progress=None, section=None, cancel: threading.Event | None = None) -> dict:
    cancel = cancel or threading.Event()
    progress = progress or (lambda pct, msg: None)
    section = section or (lambda name, data: None)
    conn_t, http_t = float(cfg["connect_timeout"]), float(cfg["http_timeout"])
    selectors = [s.strip() for s in str(cfg.get("dkim_selectors", "")).split(",") if s.strip()]
    result = {"app": APP_NAME, "version": APP_VERSION, "input": target.original, "domain": target.domain,
              "unicode_domain": target.unicode_domain, "timestamp": now_iso(), "sections": {}}
    done = 0

    def record(name: str, data: dict) -> None:
        nonlocal done
        result["sections"][name] = data
        done += 1
        section(name, data)
        progress(int(done / TOTAL_STEPS * 100), f"Completed: {SECTION_LABELS[name]}")

    def check() -> None:
        if cancel.is_set():
            raise AnalysisCancelled()

    progress(0, "Starting analysis...")
    page_full: dict = {}
    phase1 = {
        "dns": lambda: dns_service.lookup_all(target.domain, cfg["resolver"], cfg["custom_resolver"], conn_t, selectors),
        "page": lambda: fetch_with_fallback(target, http_t),
        "domain": lambda: rdap_service.lookup_domain(target.domain, http_t),
        "ssl": lambda: ssl_service.analyze_tls(target.domain, 443, conn_t),
        "redirect": lambda: http_service.check_https_redirect(target.domain, http_t),
    }
    pool = ThreadPoolExecutor(max_workers=5)
    try:
        futures = {pool.submit(_safe, name, fn): name for name, fn in phase1.items()}
        for fut in as_completed(futures):
            check()
            name, data = futures[fut], fut.result()
            if name == "page":
                page_full = data
                data = {k: v for k, v in data.items() if k != "body"}
            record(name, data)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    check()
    headers, body, cookies = page_full.get("headers", {}), page_full.get("body", ""), page_full.get("cookies", [])
    record("tech", _safe("tech", lambda: {**tech_service.detect(headers, body, cookies), "timestamp": now_iso()}))
    record("security", _safe("security", lambda: ssl_service.security_headers(headers)))
    check()
    tech_cdns = [t["name"] for t in result["sections"]["tech"].get("technologies", []) if t["category"] == "CDN"]
    record("hosting", _safe("hosting", lambda: hosting_service.analyze(
        target.domain, result["sections"].get("dns"), result["sections"].get("domain"), tech_cdns, conn_t,
        cfg["resolver"], cfg["custom_resolver"])))
    progress(100, "Analysis complete")
    return result
