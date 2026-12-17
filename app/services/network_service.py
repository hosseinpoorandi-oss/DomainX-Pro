"""Bounded network diagnostics: ICMP ping, traceroute, TCP, IPv4/IPv6, HTTP(S) connectivity."""
from __future__ import annotations

import re
import socket
import statistics
import subprocess
import sys
import threading
import time

from app.services import dns_service, http_service
from app.utils.dates import now_iso

IS_WINDOWS = sys.platform.startswith("win")
MAX_ATTEMPTS = 10
ICMP_NOTE = "ICMP latency is not the same as HTTP response time. A failed ping does not mean the website is offline, because many hosts block ICMP."


def latency_stats(samples: list[float], sent: int) -> dict:
    received = len(samples)
    loss = round((sent - received) / sent * 100, 1) if sent else None
    if not samples:
        return {"min": None, "avg": None, "max": None, "jitter": None, "loss_pct": loss, "sent": sent, "received": 0}
    jitter = statistics.mean(abs(b - a) for a, b in zip(samples, samples[1:])) if received > 1 else 0.0
    return {"min": round(min(samples), 2), "avg": round(statistics.mean(samples), 2), "max": round(max(samples), 2),
            "jitter": round(jitter, 2), "loss_pct": loss, "sent": sent, "received": received}


def _run(cmd: list[str], timeout: float, cancel: threading.Event | None) -> tuple[str, int | None]:
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, creationflags=flags)
    deadline = time.monotonic() + timeout
    while True:
        try:
            out, _ = proc.communicate(timeout=0.25)
            return out.decode(errors="replace"), proc.returncode
        except subprocess.TimeoutExpired:
            if (cancel and cancel.is_set()) or time.monotonic() > deadline:
                proc.kill()
                out, _ = proc.communicate()
                return out.decode(errors="replace"), None


def parse_ping_times(output: str) -> list[float]:
    times = []
    for line in output.splitlines():
        if "ttl" not in line.lower():
            continue
        m = re.search(r"[=<]\s*(\d+(?:[.,]\d+)?)\s*ms", line, re.I)
        if m:
            times.append(float(m.group(1).replace(",", ".")))
    return times


def ping_host(host: str, count: int = 4, timeout: float = 3.0, cancel=None, emit=None) -> dict:
    count = max(1, min(int(count), MAX_ATTEMPTS))
    timeout = max(1.0, min(float(timeout), 10.0))
    cmd = ["ping", "-n", str(count), "-w", str(int(timeout * 1000)), host] if IS_WINDOWS else ["ping", "-c", str(count), "-W", str(int(timeout)), host]
    start = time.perf_counter()
    try:
        output, _ = _run(cmd, count * (timeout + 1) + 5, cancel)
    except FileNotFoundError:
        return {"kind": "Ping", "error": "The 'ping' command is not available on this system.", "lines": ["The 'ping' command is not available."]}
    samples = parse_ping_times(output)
    stats = latency_stats(samples, count)
    lines = [f"ICMP ping to {host} ({count} attempts)", f"Replies: {stats['received']}/{count}  Loss: {stats['loss_pct']}%"]
    if samples:
        lines.append(f"Min {stats['min']} ms  Avg {stats['avg']} ms  Max {stats['max']} ms  Jitter {stats['jitter']} ms")
    else:
        lines.append("No ICMP replies were received. ICMP may be blocked or filtered. This does not mean the website is offline.")
    return {"kind": "Ping", "samples": samples, "stats": stats, "duration_s": round(time.perf_counter() - start, 2),
            "lines": lines, "raw": output, "note": ICMP_NOTE, "timestamp": now_iso()}


def traceroute(host: str, max_hops: int = 20, cancel=None, emit=None) -> dict:
    max_hops = max(1, min(int(max_hops), 30))
    cmd = ["tracert", "-d", "-h", str(max_hops), "-w", "1000", host] if IS_WINDOWS else ["traceroute", "-n", "-m", str(max_hops), "-w", "1", host]
    start = time.perf_counter()
    try:
        output, rc = _run(cmd, max_hops * 4 + 15, cancel)
    except FileNotFoundError:
        return {"kind": "Traceroute", "error": "The traceroute command is not available on this system.", "lines": ["The traceroute command is not available."]}
    lines = [ln.rstrip() for ln in output.splitlines() if ln.strip()]
    hops = [ln for ln in lines if re.match(r"^\s*\d+\s", ln)]
    note = "Some routers do not answer traceroute probes, so '*' entries are normal." if hops else ""
    return {"kind": "Traceroute", "hops": hops, "lines": [f"Traceroute to {host} (max {max_hops} hops)"] + lines + ([note] if note else []),
            "duration_s": round(time.perf_counter() - start, 2), "timestamp": now_iso()}


def tcp_test(host: str, port: int = 443, attempts: int = 4, timeout: float = 4.0, cancel=None, emit=None) -> dict:
    attempts = max(1, min(int(attempts), MAX_ATTEMPTS))
    samples, errors = [], []
    start = time.perf_counter()
    for i in range(attempts):
        if cancel and cancel.is_set():
            break
        t0 = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                ms = round((time.perf_counter() - t0) * 1000, 2)
                samples.append(ms)
                if emit:
                    emit(ms)
        except socket.gaierror:
            errors.append("DNS resolution failed")
            break
        except OSError as exc:
            errors.append(exc.__class__.__name__)
        time.sleep(0.2)
    sent = attempts if not (cancel and cancel.is_set()) else len(samples) + len(errors)
    stats = latency_stats(samples, max(sent, 1))
    lines = [f"TCP connect test to {host}:{port} ({attempts} attempts)", f"Successful: {stats['received']}/{attempts}  Loss: {stats['loss_pct']}%"]
    if samples:
        lines.append(f"Min {stats['min']} ms  Avg {stats['avg']} ms  Max {stats['max']} ms  Jitter {stats['jitter']} ms")
    if errors:
        lines.append("Errors: " + ", ".join(sorted(set(errors))))
    return {"kind": "TCP", "samples": samples, "stats": stats, "duration_s": round(time.perf_counter() - start, 2),
            "lines": lines, "timestamp": now_iso()}


def http_test(host: str, scheme: str, timeout: float = 10.0, cancel=None, emit=None) -> dict:
    page = http_service.fetch_page(f"{scheme}://{host}/", timeout, max_bytes=20_000)
    if page["status"] is None:
        lines = [f"{scheme.upper()} connectivity test: FAILED - {page['error']}"]
    else:
        lines = [f"{scheme.upper()} connectivity test: HTTP {page['status']} {page['reason'] or ''}",
                 f"Time to first byte: {page['ttfb_ms']} ms  Total: {page['total_ms']} ms  Redirects: {page['redirects']}",
                 f"Final URL: {page['final_url']}"]
        if page.get("tls_error"):
            lines.append(page["tls_error"])
    return {"kind": scheme.upper(), "lines": lines, "page": {k: v for k, v in page.items() if k != "body"}, "timestamp": now_iso()}


def ip_connectivity(host: str, port: int = 443, timeout: float = 4.0, cancel=None, emit=None) -> dict:
    lines, result = [f"IPv4 / IPv6 connectivity for {host}:{port}"], {}
    for label, family in (("IPv4", socket.AF_INET), ("IPv6", socket.AF_INET6)):
        try:
            infos = socket.getaddrinfo(host, port, family, socket.SOCK_STREAM)
        except socket.gaierror:
            result[label] = {"resolved": False}
            lines.append(f"{label}: no {'A' if label == 'IPv4' else 'AAAA'} address available")
            continue
        addr = infos[0][4][0]
        t0 = time.perf_counter()
        try:
            with socket.create_connection((addr, port), timeout=timeout):
                ms = round((time.perf_counter() - t0) * 1000, 2)
            result[label] = {"resolved": True, "ip": addr, "connected": True, "ms": ms}
            lines.append(f"{label}: connected to {addr} in {ms} ms")
        except OSError as exc:
            result[label] = {"resolved": True, "ip": addr, "connected": False}
            lines.append(f"{label}: {addr} resolved but connection failed ({exc.__class__.__name__}). Your network may not support {label}.")
    return {"kind": "IP", "lines": lines, "detail": result, "timestamp": now_iso()}


def dns_lookup(host: str, resolver="System Default", custom="", timeout=5.0, cancel=None, emit=None) -> dict:
    lines = [f"DNS lookup for {host}"]
    for rtype in ("A", "AAAA"):
        res = dns_service.query_record(host, rtype, resolver, custom, timeout)
        if res["error"]:
            lines.append(f"{rtype}: {res['error']} ({res['duration_ms']} ms)")
        elif not res["records"]:
            lines.append(f"{rtype}: no records ({res['duration_ms']} ms)")
        for rec in res["records"]:
            lines.append(f"{rtype}: {rec['value']}  TTL {rec['ttl']}  ({res['duration_ms']} ms via {res['resolver']})")
    return {"kind": "DNS", "lines": lines, "timestamp": now_iso()}


def reverse_dns(host: str, resolver="System Default", custom="", timeout=5.0, cancel=None, emit=None) -> dict:
    lines = [f"Reverse DNS for the addresses of {host}"]
    found = False
    for rtype in ("A", "AAAA"):
        for rec in dns_service.query_record(host, rtype, resolver, custom, timeout)["records"]:
            found = True
            ptr = dns_service.ptr_lookup(rec["value"], resolver, custom, timeout)
            lines.append(ptr["records"][0]["value"] if ptr["records"] else f"{rec['value']} -> no PTR record ({ptr['error'] or 'none published'})")
    if not found:
        lines.append("No addresses could be resolved.")
    return {"kind": "Reverse DNS", "lines": lines, "timestamp": now_iso()}
