"""Build dashboard summary cards from an analysis result."""
from __future__ import annotations

LEVEL_TEXT = {"ok": "Healthy", "warn": "Warning", "bad": "Problem", "unknown": "Unknown"}


def _first(records: dict, rtype: str) -> str | None:
    recs = records.get(rtype, {}).get("records") or []
    return recs[0]["value"] if recs else None


def _card(key, label, value, level="unknown", ts=None):
    return {"key": key, "label": label, "value": value, "level": level, "timestamp": ts}


def build_summary(result: dict) -> dict:
    s = result.get("sections", {})
    dns, page, dom, ssl_, tech, host = (s.get(k) or {} for k in ("dns", "page", "domain", "ssl", "tech", "hosting"))
    records = dns.get("records", {})
    cards = {}
    cards["domain"] = _card("domain", "Domain Name", result.get("unicode_domain") or result.get("domain") or "-", "ok" if result.get("domain") else "unknown", result.get("timestamp"))
    ipv4, ipv6 = _first(records, "A"), _first(records, "AAAA")
    cards["ipv4"] = _card("ipv4", "Primary IPv4 Address", ipv4 or "Not Found", "ok" if ipv4 else "unknown", dns.get("timestamp"))
    cards["ipv6"] = _card("ipv6", "IPv6 Address", ipv6 or "Not Found", "ok" if ipv6 else "unknown", dns.get("timestamp"))
    status = page.get("status")
    if status is None:
        cards["website"] = _card("website", "Website Status", page.get("error") or "Unknown" if page else "Unknown", "bad" if page else "unknown", page.get("timestamp"))
        cards["http"] = _card("http", "HTTP Status Code", "-", "unknown", page.get("timestamp"))
    else:
        level = "ok" if status < 400 else ("warn" if status < 500 else "bad")
        cards["website"] = _card("website", "Website Status", ("Online" if status < 400 else "Reachable, returned an error"), level, page.get("timestamp"))
        cards["http"] = _card("http", "HTTP Status Code", f"{status} {page.get('reason') or ''}".strip(), level, page.get("timestamp"))
    total = page.get("total_ms")
    cards["resp"] = _card("resp", "Response Time", f"{total} ms" if total is not None else "Unknown",
                          "unknown" if total is None else ("ok" if total < 800 else "warn" if total < 2000 else "bad"), page.get("timestamp"))
    a = records.get("A", {})
    if a and not a.get("error"):
        ms = a.get("duration_ms")
        cards["dns"] = _card("dns", "DNS Resolution Time", f"{ms} ms", "ok" if ms < 100 else "warn" if ms < 500 else "bad", a.get("timestamp"))
    else:
        cards["dns"] = _card("dns", "DNS Resolution Time", a.get("error") or "Unknown", "bad" if a else "unknown", a.get("timestamp"))
    if ssl_ and ssl_.get("error") and not ssl_.get("https_available"):
        cards["ssl"] = _card("ssl", "SSL Status", f"HTTPS unavailable: {ssl_['error']}", "bad", ssl_.get("timestamp"))
    else:
        cards["ssl"] = _card("ssl", "SSL Status", ssl_.get("status_text") or "Unknown", ssl_.get("status", "unknown"), ssl_.get("timestamp"))
    if ssl_.get("valid_until"):
        d = ssl_.get("days_left")
        cards["ssl_exp"] = _card("ssl_exp", "SSL Expiration", f"{ssl_['valid_until']} ({d} days)", "bad" if d is not None and d < 0 else "warn" if d is not None and d <= 30 else "ok", ssl_.get("timestamp"))
    else:
        cards["ssl_exp"] = _card("ssl_exp", "SSL Expiration", "Unknown", "unknown", ssl_.get("timestamp"))
    exp_text, d = dom.get("expires_text"), dom.get("days_until_expiry")
    if exp_text:
        cards["dom_exp"] = _card("dom_exp", "Domain Expiration", f"{exp_text} ({d} days)", "bad" if d < 15 else "warn" if d < 60 else "ok", dom.get("timestamp"))
    else:
        cards["dom_exp"] = _card("dom_exp", "Domain Expiration", "Not Available", "unknown", dom.get("timestamp"))
    roles = host.get("roles", {})
    hp = roles.get("Hosting Provider")
    cards["host"] = _card("host", "Hosting Provider", hp or "Unknown", "ok" if hp and not hp.startswith("Not") else "unknown", host.get("timestamp"))
    server = next((t["name"] for t in tech.get("technologies", []) if t["category"] == "Web Server"), None) or (page.get("headers", {}).get("server") if page else None)
    cards["server"] = _card("server", "Detected Web Server", server or "Not Detected", "ok" if server else "unknown", page.get("timestamp"))
    cdn = host.get("cdn") or [t["name"] for t in tech.get("technologies", []) if t["category"] == "CDN"]
    cards["cdn"] = _card("cdn", "CDN Detection", ", ".join(cdn) if cdn else "Not Detected", "ok" if cdn else "unknown", host.get("timestamp") or tech.get("timestamp"))
    if dom and not dom.get("error"):
        cards["reg"] = _card("reg", "Domain Registration Status", "Registered" + (f" ({', '.join(dom.get('status', [])[:2])})" if dom.get("status") else ""), "ok", dom.get("timestamp"))
    else:
        cards["reg"] = _card("reg", "Domain Registration Status", "Unknown" if not dom else "Unknown - registry data unavailable", "unknown", dom.get("timestamp"))
    return cards


def history_fields(result: dict) -> dict:
    s = result.get("sections", {})
    page, ssl_, dom = s.get("page") or {}, s.get("ssl") or {}, s.get("domain") or {}
    return {"http_status": page.get("status"), "response_ms": page.get("total_ms"),
            "ssl_status": (ssl_.get("error") if ssl_.get("error") and not ssl_.get("https_available") else ssl_.get("status_text")) or "Unknown",
            "domain_expiry": dom.get("expires_text") or "Not Available"}


def findings(result: dict) -> list[str]:
    out = []
    for card in build_summary(result).values():
        if card["level"] in ("warn", "bad"):
            out.append(f"[{LEVEL_TEXT[card['level']]}] {card['label']}: {card['value']}")
    s = result.get("sections", {})
    for h in (s.get("security") or {}).get("headers", []):
        if h["level"] == "warn":
            out.append(f"[Notice] {h['name']}: {h['note']}")
    red = s.get("redirect") or {}
    if red and not red.get("error") and not red.get("redirects_to_https"):
        out.append("[Notice] HTTP does not redirect to HTTPS (checked on http://<domain>/).")
    if (s.get("page") or {}).get("tls_error"):
        out.append("[Problem] TLS certificate verification failed during the page request.")
    return out or ["No warnings or problems were detected by the checks that completed."]
