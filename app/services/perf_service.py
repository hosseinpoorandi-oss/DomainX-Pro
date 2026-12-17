"""Repeated, rate-limited performance measurements from the local machine."""
from __future__ import annotations

import time

from app.services import http_service
from app.services.network_service import latency_stats
from app.utils.dates import now_iso

SOURCE_LABEL = "Measured from this computer and its network connection (not from a remote monitoring location)."
LIMITS = {"timeout": (1.0, 30.0), "count": (1, 20), "delay": (0.5, 10.0)}


def clamp(value, key):
    lo, hi = LIMITS[key]
    return max(lo, min(hi, value))


def run_performance(host: str, count: int = 5, timeout: float = 10.0, delay: float = 1.0, cancel=None, emit=None) -> dict:
    count, timeout, delay = int(clamp(count, "count")), clamp(timeout, "timeout"), clamp(delay, "delay")
    samples = []
    for i in range(count):
        if cancel and cancel.is_set():
            break
        t0 = time.perf_counter()
        probe = http_service.timed_probe(host, 443, timeout)
        page = http_service.fetch_page(f"https://{host}/", timeout, max_bytes=500_000)
        sample = {"n": i + 1, "timestamp": now_iso(), "dns_ms": probe["dns_ms"], "tcp_ms": probe["tcp_ms"], "tls_ms": probe["tls_ms"],
                  "ttfb_ms": page["ttfb_ms"], "response_ms": page["total_ms"],
                  "total_ms": round((time.perf_counter() - t0) * 1000, 1), "size_bytes": page["size_bytes"],
                  "status": page["status"], "redirects": page["redirects"], "error": page["error"] or probe["error"]}
        samples.append(sample)
        if emit:
            emit(sample)
        waited = 0.0
        while waited < delay and i < count - 1 and not (cancel and cancel.is_set()):
            time.sleep(0.1)
            waited += 0.1
    ok = [s for s in samples if s["status"] is not None]
    return {"source": SOURCE_LABEL, "timestamp": now_iso(), "settings": {"timeout": timeout, "count": count, "delay": delay},
            "samples": samples, "successful": len(ok), "total": len(samples),
            "ttfb_stats": latency_stats([s["ttfb_ms"] for s in ok if s["ttfb_ms"] is not None], len(samples)),
            "total_stats": latency_stats([s["response_ms"] for s in ok if s["response_ms"] is not None], len(samples)),
            "cancelled": bool(cancel and cancel.is_set())}
