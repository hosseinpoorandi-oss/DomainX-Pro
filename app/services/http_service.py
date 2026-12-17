"""HTTP helpers: page fetch with timing, HTTPS redirect check, TCP/TLS timing probe."""
from __future__ import annotations

import socket
import ssl
import time

import httpx

from app.utils.dates import now_iso

USER_AGENT = "Mozilla/5.0 (compatible; DomainXPro/1.0; lightweight diagnostic)"
MAX_BODY_BYTES = 1_000_000


def describe_error(exc: Exception) -> str:
    text = str(exc)
    low = text.lower()
    if isinstance(exc, httpx.ConnectTimeout):
        return "Connection timed out"
    if isinstance(exc, httpx.TimeoutException):
        return "The request timed out"
    if isinstance(exc, httpx.TooManyRedirects):
        return "Too many redirects"
    if isinstance(exc, httpx.ConnectError):
        if "certificate verify failed" in low:
            return "TLS certificate verification failed"
        if "getaddrinfo" in low or "name or service not known" in low or "errno -2" in low or "errno -3" in low or "nodename" in low:
            return "DNS resolution failed (the host name could not be resolved)"
        if "refused" in low:
            return "Connection refused by the server"
        return f"Connection failed: {text[:120]}"
    return f"{exc.__class__.__name__}: {text[:120]}"


def _cert_failure(exc: Exception) -> bool:
    low = str(exc).lower()
    return "certificate verify failed" in low or "certificate_verify_failed" in low


def fetch_page(url: str, timeout: float = 10.0, max_bytes: int = MAX_BODY_BYTES, transport=None) -> dict:
    out = {"url": url, "final_url": None, "status": None, "reason": None, "headers": {}, "redirects": 0, "chain": [],
           "ttfb_ms": None, "total_ms": None, "size_bytes": 0, "truncated": False, "body": "", "cookies": [],
           "http_version": None, "tls_verified": None, "tls_error": None, "error": None, "note": None, "timestamp": now_iso()}
    for verify in (True, False):
        try:
            start = time.perf_counter()
            headers = {"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}
            with httpx.Client(follow_redirects=True, max_redirects=8, timeout=httpx.Timeout(timeout), verify=verify,
                              headers=headers, transport=transport) as client:
                with client.stream("GET", url) as resp:
                    ttfb = (time.perf_counter() - start) * 1000
                    buf = bytearray()
                    for chunk in resp.iter_bytes():
                        buf.extend(chunk)
                        if len(buf) >= max_bytes:
                            out["truncated"] = True
                            break
                    total = (time.perf_counter() - start) * 1000
                    cookies = []
                    for r in list(resp.history) + [resp]:
                        for raw in r.headers.get_list("set-cookie"):
                            name = raw.split("=", 1)[0].strip()
                            if name:
                                cookies.append(name)
                    out.update(
                        status=resp.status_code, reason=resp.reason_phrase, final_url=str(resp.url),
                        headers={k.lower(): v for k, v in resp.headers.items()}, redirects=len(resp.history),
                        chain=[f"{r.status_code} {r.url}" for r in resp.history], ttfb_ms=round(ttfb, 1),
                        total_ms=round(total, 1), size_bytes=len(buf), cookies=sorted(set(cookies)),
                        http_version=resp.http_version, error=None,
                        body=bytes(buf).decode(resp.encoding or "utf-8", errors="replace"),
                    )
                    out["tls_verified"] = verify if str(resp.url).startswith("https") else None
            return out
        except httpx.HTTPError as exc:
            if verify and url.startswith("https") and _cert_failure(exc):
                out["tls_error"] = "TLS certificate verification failed; the page was retrieved without verification for analysis only."
                continue
            out["error"] = describe_error(exc)
            return out
        except Exception as exc:  # noqa: BLE001 - never let a worker crash
            out["error"] = describe_error(exc)
            return out
    return out


def check_https_redirect(domain: str, timeout: float = 10.0, transport=None) -> dict:
    out = {"status": None, "location": None, "redirects_to_https": False, "error": None, "timestamp": now_iso()}
    try:
        with httpx.Client(follow_redirects=False, timeout=httpx.Timeout(timeout), headers={"User-Agent": USER_AGENT}, transport=transport) as client:
            resp = client.get(f"http://{domain}/")
            out["status"] = resp.status_code
            location = resp.headers.get("location", "")
            out["location"] = location or None
            out["redirects_to_https"] = 300 <= resp.status_code < 400 and location.lower().startswith("https://")
    except httpx.HTTPError as exc:
        out["error"] = describe_error(exc)
    return out


def timed_probe(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    """Measure DNS, TCP connect and TLS handshake time separately."""
    out = {"ip": None, "dns_ms": None, "tcp_ms": None, "tls_ms": None, "error": None}
    sock = None
    try:
        t0 = time.perf_counter()
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        out["dns_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        family, _, _, _, sockaddr = infos[0]
        out["ip"] = sockaddr[0]
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        t1 = time.perf_counter()
        sock.connect(sockaddr)
        out["tcp_ms"] = round((time.perf_counter() - t1) * 1000, 2)
        if port == 443:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # timing only; certificates are analysed elsewhere
            t2 = time.perf_counter()
            tls_sock = ctx.wrap_socket(sock, server_hostname=host)
            out["tls_ms"] = round((time.perf_counter() - t2) * 1000, 2)
            sock = tls_sock
    except socket.gaierror:
        out["error"] = "DNS resolution failed"
    except socket.timeout:
        out["error"] = "Connection timed out"
    except (OSError, ssl.SSLError) as exc:
        out["error"] = f"{exc.__class__.__name__}: {str(exc)[:100]}"
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    return out
