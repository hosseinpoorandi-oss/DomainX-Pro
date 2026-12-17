"""WHOIS fallback over TCP port 43 (used when RDAP is unavailable, e.g. .ir)."""
from __future__ import annotations

import re
import socket

from app.utils.dates import parse_datetime

_KEYS = {
    "created": ("creation date", "created", "registered", "created date", "registration time", "domain registration date"),
    "updated": ("updated date", "last-updated", "last updated", "changed", "modified", "last modified"),
    "expires": ("registry expiry date", "expiration date", "expire-date", "expires", "paid-till", "registrar registration expiration date", "expiry date"),
    "registrar": ("registrar",),
    "iana_id": ("registrar iana id",),
    "nameserver": ("name server", "nserver", "nameserver"),
    "status": ("domain status", "status"),
    "org": ("registrant organization", "registrant organisation"),
    "country": ("registrant country",),
}
_NOT_FOUND = ("no match", "not found", "no entries found", "no data found", "status: free", "status: available")


def whois_query(server: str, query: str, timeout: float = 8.0) -> str:
    with socket.create_connection((server, 43), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((query + "\r\n").encode("utf-8"))
        chunks, size = [], 0
        while size < 100_000:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            size += len(data)
    return b"".join(chunks).decode("utf-8", errors="replace")


def find_server(tld: str, timeout: float = 8.0) -> str | None:
    if tld == "ir":
        return "whois.nic.ir"
    text = whois_query("whois.iana.org", tld, timeout)
    m = re.search(r"^whois:\s*(\S+)", text, re.I | re.M)
    return m.group(1) if m else None


def parse_whois(text: str) -> dict:
    out = {"created": None, "updated": None, "expires": None, "registrar": None, "iana_id": None,
           "nameservers": [], "status": [], "org": None, "country": None}
    for line in text.splitlines():
        if ":" not in line or line.lstrip().startswith(("%", "#", ">>>")):
            continue
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if not value:
            continue
        for field, names in _KEYS.items():
            if key not in names:
                continue
            if field == "nameserver":
                host = value.split()[0].lower().rstrip(".")
                if host not in out["nameservers"]:
                    out["nameservers"].append(host)
            elif field == "status":
                out["status"].append(value.split()[0])
            elif field in ("created", "updated", "expires"):
                if out[field] is None:
                    out[field] = parse_datetime(value)
            elif out[field] is None:
                out[field] = value
    return out


def lookup(domain: str, timeout: float = 8.0) -> dict:
    tld = domain.rsplit(".", 1)[-1]
    try:
        server = find_server(tld, timeout)
        if not server:
            return {"found": False, "error": f"No WHOIS server is known for .{tld}"}
        text = whois_query(server, domain, timeout)
    except (OSError, socket.timeout) as exc:
        return {"found": False, "error": f"WHOIS server unreachable ({exc.__class__.__name__})"}
    if any(marker in text.lower() for marker in _NOT_FOUND) and "expire" not in text.lower():
        return {"found": False, "error": "The domain was not found in the WHOIS database"}
    data = parse_whois(text)
    if not (data["expires"] or data["created"] or data["nameservers"] or data["registrar"]):
        return {"found": False, "error": "The WHOIS response could not be parsed"}
    data.update(found=True, source=f"WHOIS ({server})", queried_domain=domain)
    return data
