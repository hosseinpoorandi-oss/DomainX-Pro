"""DNS queries (dnspython): record lookup, PTR, SPF / DMARC / DKIM, DNSSEC presence."""
from __future__ import annotations

import ipaddress
import re
import time
from concurrent.futures import ThreadPoolExecutor

import dns.exception
import dns.resolver
import dns.reversename

from app.utils.dates import now_iso

RESOLVER_PRESETS: dict[str, list[str] | None] = {
    "System Default": None,
    "Cloudflare DNS": ["1.1.1.1", "1.0.0.1"],
    "Google Public DNS": ["8.8.8.8", "8.8.4.4"],
    "Custom Resolver": [],
}
RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA", "SRV", "DS", "DNSKEY"]


def parse_custom_resolvers(text: str) -> list[str]:
    ips = [p for p in re.split(r"[,\s;]+", text or "") if p]
    if not ips:
        raise ValueError("Enter at least one custom resolver IP address.")
    for ip in ips:
        ipaddress.ip_address(ip)  # raises ValueError for invalid addresses
    return ips


def build_resolver(name: str, custom: str, timeout: float):
    if name not in RESOLVER_PRESETS:
        name = "System Default"
    if name == "System Default":
        try:
            resolver = dns.resolver.Resolver(configure=True)
            label = f"System Default ({', '.join(resolver.nameservers)})"
        except dns.resolver.NoResolverConfiguration:
            resolver = dns.resolver.Resolver(configure=False)
            resolver.nameservers = list(RESOLVER_PRESETS["Cloudflare DNS"])
            label = "Cloudflare DNS (system resolver unavailable)"
    else:
        ips = parse_custom_resolvers(custom) if name == "Custom Resolver" else list(RESOLVER_PRESETS[name])
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = ips
        label = f"{name} ({', '.join(ips)})"
    resolver.timeout = min(float(timeout), 4.0)
    resolver.lifetime = float(timeout)
    return resolver, label


def rdata_text(rdata) -> str:
    strings = getattr(rdata, "strings", None)
    if strings is not None:
        return b"".join(strings).decode("utf-8", errors="replace")
    return rdata.to_text()


def query_record(domain: str, rtype: str, name: str = "System Default", custom: str = "", timeout: float = 5.0) -> dict:
    out = {"type": rtype, "name": domain, "records": [], "duration_ms": 0.0, "resolver": "", "timestamp": now_iso(), "error": None}
    start = time.perf_counter()
    try:
        resolver, out["resolver"] = build_resolver(name, custom, timeout)
        answer = resolver.resolve(domain, rtype, raise_on_no_answer=False)
        if answer.rrset is not None:
            ttl = answer.rrset.ttl
            out["records"] = [{"value": rdata_text(rd), "ttl": ttl} for rd in answer.rrset]
    except dns.resolver.NXDOMAIN:
        out["error"] = "Domain does not exist (NXDOMAIN)"
    except dns.resolver.NoNameservers:
        out["error"] = "All name servers failed or refused the query"
    except dns.exception.Timeout:
        out["error"] = "The DNS query timed out"
    except ValueError as exc:
        out["error"] = str(exc)
    except dns.exception.DNSException as exc:
        out["error"] = f"DNS error: {exc.__class__.__name__}"
    out["duration_ms"] = round((time.perf_counter() - start) * 1000, 2)
    return out


def ptr_lookup(ip: str, name="System Default", custom="", timeout=5.0) -> dict:
    rev = dns.reversename.from_address(ip).to_text()
    res = query_record(rev, "PTR", name, custom, timeout)
    res["ip"] = ip
    for rec in res["records"]:
        rec["value"] = f"{ip} -> {rec['value']}"
    return res


def dnssec_info(records: dict) -> dict:
    ds = bool(records.get("DS", {}).get("records"))
    key = bool(records.get("DNSKEY", {}).get("records"))
    if ds and key:
        text = "DS records are published at the parent zone and DNSKEY records are present. The zone appears to be DNSSEC-signed. This tool does not validate the signature chain."
    elif key:
        text = "DNSKEY records were found but no DS record was returned. The delegation may not be signed at the parent zone."
    elif ds:
        text = "A DS record was found at the parent zone but no DNSKEY record was returned by the resolver."
    else:
        text = "No DS or DNSKEY records were returned. DNSSEC information is not present for this domain."
    return {"ds_present": ds, "dnskey_present": key, "explanation": text}


def _first_txt(result: dict, prefix: str) -> str | None:
    for rec in result.get("records", []):
        if rec["value"].lower().startswith(prefix):
            return rec["value"]
    return None


def email_auth(domain: str, txt_result: dict, name: str, custom: str, timeout: float, selectors: list[str]) -> dict:
    spf = _first_txt(txt_result, "v=spf1")
    dmarc_res = query_record(f"_dmarc.{domain}", "TXT", name, custom, timeout)
    dmarc = _first_txt(dmarc_res, "v=dmarc1")
    policy = None
    if dmarc:
        m = re.search(r"(?:^|;)\s*p\s*=\s*([a-zA-Z]+)", dmarc)
        policy = m.group(1).lower() if m else None
    dkim = []
    for sel in selectors:
        res = query_record(f"{sel}._domainkey.{domain}", "TXT", name, custom, timeout)
        value = next((r["value"] for r in res["records"] if "v=dkim1" in r["value"].lower() or "p=" in r["value"].lower()), None)
        dkim.append({"selector": sel, "present": bool(value), "value": value, "error": None if value else res["error"]})
    return {
        "spf": {"present": bool(spf), "value": spf},
        "dmarc": {"present": bool(dmarc), "value": dmarc, "policy": policy, "error": dmarc_res["error"] if not dmarc else None},
        "dkim": dkim,
        "dkim_note": "DKIM selectors cannot be discovered from DNS. Only the selectors listed in Settings were checked." if dkim else "No DKIM selectors were configured, so DKIM was not checked.",
    }


def lookup_all(domain: str, name: str = "System Default", custom: str = "", timeout: float = 5.0, selectors: list[str] | None = None) -> dict:
    _, label = build_resolver(name, custom, timeout)  # validates resolver settings early
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {t: pool.submit(query_record, domain, t, name, custom, timeout) for t in RECORD_TYPES}
        records = {t: f.result() for t, f in futures.items()}
    ips = [r["value"] for t in ("A", "AAAA") for r in records[t]["records"]][:4]
    ptr = [ptr_lookup(ip, name, custom, timeout) for ip in ips]
    return {
        "domain": domain, "resolver": label, "timestamp": now_iso(),
        "records": records, "ptr": ptr,
        "dnssec": dnssec_info(records),
        "email_auth": email_auth(domain, records["TXT"], name, custom, timeout, selectors or []),
    }
