"""Turn raw section data into (label, value) rows shared by UI pages and exports."""
from __future__ import annotations

NA = "Not Available"


def _v(value, default=NA):
    return default if value in (None, "", []) else value


def domain_rows(d: dict) -> list[tuple[str, str]]:
    if not d:
        return []
    exp = d.get("days_until_expiry")
    return [
        ("Domain Name", _v(d.get("queried_domain"))),
        ("Data Source", _v(d.get("source"))),
        ("Registrar Name", _v(d.get("registrar"))),
        ("Registrar IANA ID", _v(d.get("iana_id"))),
        ("Registration Date", _v(d.get("created_text"))),
        ("Last Updated Date", _v(d.get("updated_text"))),
        ("Expiration Date", _v(d.get("expires_text"))),
        ("Days Until Expiration", _v(exp)),
        ("Domain Age", _v(d.get("age"))),
        ("Domain Status", ", ".join(d.get("status") or []) or NA),
        ("Nameservers", ", ".join(d.get("nameservers") or []) or NA),
        ("DNSSEC Status", _v(d.get("dnssec"))),
        ("Registrant Organization", _v(d.get("registrant_org"))),
        ("Registrant Country", _v(d.get("registrant_country"))),
        ("Registrar Abuse Contact", " / ".join(x for x in (d.get("abuse_email"), d.get("abuse_phone")) if x) or NA),
    ]


def ssl_rows(s: dict) -> list[tuple[str, str]]:
    if not s:
        return []
    yn = lambda x: "Yes" if x else "No"  # noqa: E731
    return [
        ("HTTPS Availability", yn(s.get("https_available")) if "https_available" in s else NA),
        ("TLS Version", _v(s.get("tls_version"))),
        ("Certificate Subject", _v(s.get("subject"))),
        ("Certificate Issuer", _v(s.get("issuer"))),
        ("Valid From", _v(s.get("valid_from"))),
        ("Valid Until", _v(s.get("valid_until"))),
        ("Days Until Expiration", _v(s.get("days_left"))),
        ("Hostname Match", yn(s["hostname_match"]) if "hostname_match" in s else NA),
        ("Chain Verification", ("Verified" if s.get("chain_verified") else f"Not verified: {s.get('chain_error')}") if s.get("chain_verified") is not None else NA),
        ("SHA-256 Fingerprint", _v(s.get("fingerprint_sha256"))),
        ("Negotiated Protocol (ALPN)", _v(s.get("alpn"))),
        ("Cipher Suite", _v(s.get("cipher"))),
        ("Error", _v(s.get("error"), "None")),
    ]


def page_rows(p: dict) -> list[tuple[str, str]]:
    if not p:
        return []
    return [
        ("Requested URL", _v(p.get("url"))), ("Final URL", _v(p.get("final_url"))),
        ("HTTP Status", f"{p['status']} {p.get('reason') or ''}".strip() if p.get("status") else NA),
        ("Time To First Byte", f"{p['ttfb_ms']} ms" if p.get("ttfb_ms") is not None else NA),
        ("HTTP Response Time", f"{p['total_ms']} ms" if p.get("total_ms") is not None else NA),
        ("Downloaded Size", f"{p['size_bytes']} bytes" + (" (truncated)" if p.get("truncated") else "")),
        ("Redirect Count", p.get("redirects", 0)), ("HTTP Version", _v(p.get("http_version"))),
        ("Error", _v(p.get("error"), "None")), ("Measured", "From this computer's network, " + str(p.get("timestamp"))),
    ]


HOSTING_COLUMNS = ["IP", "Version", "ASN", "ASN Organization", "Network Owner", "Country", "Region", "City", "Reverse DNS"]


def hosting_ip_rows(h: dict) -> list[list]:
    return [[r["ip"], r["version"], f"AS{r['asn']}" if r.get("asn") else NA, _v(r.get("asn_org")), _v(r.get("network_owner")),
             _v(r.get("country")), _v(r.get("region")), _v(r.get("city")), _v(r.get("rdns"))] for r in (h or {}).get("ips", [])]


def dns_rows(dns: dict) -> list[list]:
    rows = []
    for rtype, res in (dns or {}).get("records", {}).items():
        for rec in res["records"]:
            rows.append([rtype, rec["value"], rec["ttl"], f"{res['duration_ms']} ms", res["resolver"], res["timestamp"]])
    for res in (dns or {}).get("ptr", []):
        for rec in res["records"]:
            rows.append(["PTR", rec["value"], rec["ttl"], f"{res['duration_ms']} ms", res["resolver"], res["timestamp"]])
    return rows
