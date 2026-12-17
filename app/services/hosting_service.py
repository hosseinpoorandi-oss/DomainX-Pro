"""Hosting / network intelligence: ASN, geolocation, reverse DNS, provider roles."""
from __future__ import annotations

import ipaddress

import requests

from app.services import dns_service
from app.utils.dates import now_iso

GEO_URL = "https://ipwho.is/{ip}"
CDN_ORG_HINTS = {"cloudflare": "Cloudflare", "akamai": "Akamai", "fastly": "Fastly", "arvan": "ArvanCloud",
                 "imperva": "Imperva", "incapsula": "Imperva", "sucuri": "Sucuri", "bunny": "BunnyCDN",
                 "stackpath": "StackPath", "edgecast": "Edgio", "edgio": "Edgio", "cloudfront": "Amazon CloudFront"}
DNS_PROVIDER_HINTS = {"cloudflare.com": "Cloudflare", "awsdns": "Amazon Route 53", "googledomains.com": "Google Domains / Cloud DNS",
                      "azure-dns": "Microsoft Azure DNS", "domaincontrol.com": "GoDaddy", "nsone.net": "NS1", "dnsimple": "DNSimple",
                      "arvancdn": "ArvanCloud", "arvancloud": "ArvanCloud", "registrar-servers.com": "Namecheap", "ultradns": "UltraDNS",
                      "dynect.net": "Oracle Dyn"}


def geo_lookup(ip: str, timeout: float = 6.0) -> dict:
    try:
        resp = requests.get(GEO_URL.format(ip=ip), timeout=timeout, headers={"User-Agent": "DomainXPro/1.0"})
        data = resp.json()
        if not data.get("success", False):
            return {}
        conn = data.get("connection") or {}
        return {"asn": conn.get("asn"), "asn_org": conn.get("org"), "isp": conn.get("isp"), "country": data.get("country"),
                "region": data.get("region"), "city": data.get("city"), "source": "ipwho.is"}
    except (requests.RequestException, ValueError):
        return {}


def cymru_lookup(ip: str, timeout: float = 5.0) -> dict:
    try:
        if ipaddress.ip_address(ip).version != 4:
            return {}
    except ValueError:
        return {}
    q = ".".join(reversed(ip.split("."))) + ".origin.asn.cymru.com"
    res = dns_service.query_record(q, "TXT", "Cloudflare DNS", "", timeout)
    if not res["records"]:
        return {}
    parts = [p.strip() for p in res["records"][0]["value"].split("|")]
    if len(parts) < 3:
        return {}
    asn = parts[0].split()[0]
    out = {"asn": int(asn) if asn.isdigit() else asn, "prefix": parts[1], "country": parts[2], "source": "Team Cymru DNS"}
    name = dns_service.query_record(f"AS{asn}.asn.cymru.com", "TXT", "Cloudflare DNS", "", timeout)
    if name["records"]:
        tail = name["records"][0]["value"].split("|")
        if tail:
            out["asn_org"] = tail[-1].strip()
    return out


def detect_cdns(tech_cdns: list[str], ip_rows: list[dict]) -> list[str]:
    found = list(tech_cdns)
    for row in ip_rows:
        text = f"{row.get('asn_org') or ''} {row.get('isp') or ''}".lower()
        for hint, name in CDN_ORG_HINTS.items():
            if hint in text and name not in found:
                found.append(name)
    return found


def dns_provider(nameservers: list[str]) -> str:
    if not nameservers:
        return "Not Available"
    for ns in nameservers:
        for hint, provider in DNS_PROVIDER_HINTS.items():
            if hint in ns.lower():
                return provider
    parent = ".".join(nameservers[0].split(".")[-2:])
    return f"{parent} (inferred from name servers)"


def analyze(domain: str, dns_data: dict | None, domain_info: dict | None, tech_cdns: list[str], timeout: float = 6.0,
            resolver: str = "System Default", custom: str = "") -> dict:
    out = {"ips": [], "cdn": [], "roles": {}, "nameservers": [], "error": None, "timestamp": now_iso(),
           "note": "If a CDN or reverse proxy is in use, the visible IP address belongs to that network and is not necessarily the origin server. No attempt is made to bypass CDN protections."}
    records = (dns_data or {}).get("records", {})
    ips = [r["value"] for t in ("A", "AAAA") for r in records.get(t, {}).get("records", [])][:6]
    ns = [r["value"].lower().rstrip(".") for r in records.get("NS", {}).get("records", [])]
    if not ns and domain_info:
        ns = list(domain_info.get("nameservers") or [])
    out["nameservers"] = sorted(set(ns))
    if not ips:
        out["error"] = "No IP addresses were resolved for this domain"
    for ip in ips:
        info = geo_lookup(ip, timeout)
        if not info.get("asn"):
            info = {**cymru_lookup(ip, timeout), **{k: v for k, v in info.items() if v}}
        ptr = dns_service.ptr_lookup(ip, resolver, custom, timeout)
        out["ips"].append({
            "ip": ip, "version": f"IPv{ipaddress.ip_address(ip).version}",
            "asn": info.get("asn"), "asn_org": info.get("asn_org"), "network_owner": info.get("asn_org") or info.get("isp"),
            "isp": info.get("isp"), "country": info.get("country"), "region": info.get("region"), "city": info.get("city"),
            "rdns": ptr["records"][0]["value"].split("-> ", 1)[-1] if ptr["records"] else None,
            "source": info.get("source"),
        })
    cdns = detect_cdns(tech_cdns, out["ips"])
    out["cdn"] = cdns
    first_owner = next((r["network_owner"] for r in out["ips"] if r["network_owner"]), None)
    if cdns:
        hosting = f"Not identifiable - traffic is served through {', '.join(cdns)}"
    elif first_owner:
        hosting = f"{first_owner} (inferred from the IP network owner)"
    else:
        hosting = "Not Available"
    out["roles"] = {
        "Hosting Provider": hosting,
        "Domain Registrar": (domain_info or {}).get("registrar") or "Not Available",
        "DNS Provider": dns_provider(out["nameservers"]),
        "CDN Provider": ", ".join(cdns) if cdns else "Not Detected",
    }
    return out
