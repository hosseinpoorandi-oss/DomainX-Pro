"""RDAP lookup (primary) with WHOIS fallback."""
from __future__ import annotations

import httpx

from app.services import whois_service
from app.utils.dates import age_text, days_until, parse_datetime, fmt, now_iso
from app.utils.validation import candidate_domains

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
REDACTED = "Redacted for Privacy"
NOT_PUBLIC = "Not Publicly Available"
_cache: dict = {}


def _walk(entities):
    for entity in entities or []:
        yield entity
        yield from _walk(entity.get("entities"))


def _vcard(entity: dict, field: str):
    arr = entity.get("vcardArray")
    if not arr or len(arr) < 2:
        return None
    for item in arr[1]:
        if len(item) >= 4 and item[0] == field:
            return item[3]
    return None


def _text(value) -> str:
    if isinstance(value, list):
        value = " ".join(str(v) for v in value if v)
    return str(value).strip() if value else ""


def privacy_value(value) -> str:
    text = _text(value)
    if not text:
        return NOT_PUBLIC
    low = text.lower()
    if "redacted" in low or "privacy" in low or "withheld" in low:
        return REDACTED
    return text


def _country(entity: dict) -> str:
    adr = _vcard(entity, "adr")
    if isinstance(adr, list) and len(adr) >= 7 and adr[6]:
        return _text(adr[6])
    for item in (entity.get("vcardArray") or [None, []])[1]:
        if item and item[0] == "adr":
            cc = (item[1] or {}).get("cc")
            if cc:
                return cc
    return ""


def empty_info() -> dict:
    return {
        "source": None, "queried_domain": None, "registrar": None, "iana_id": None,
        "created": None, "updated": None, "expires": None, "days_until_expiry": None, "age": None,
        "status": [], "nameservers": [], "dnssec": None,
        "registrant_org": NOT_PUBLIC, "registrant_country": NOT_PUBLIC,
        "abuse_email": None, "abuse_phone": None, "error": None, "timestamp": now_iso(),
        "note": "The registration date is the original registration of the domain and does not necessarily show when the current owner acquired it.",
    }


def parse_rdap(data: dict, queried: str) -> dict:
    info = empty_info()
    info.update(source="RDAP", queried_domain=queried)
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
    info["created"] = parse_datetime(events.get("registration"))
    info["updated"] = parse_datetime(events.get("last changed"))
    info["expires"] = parse_datetime(events.get("expiration"))
    info["status"] = list(data.get("status") or [])
    info["nameservers"] = sorted({(ns.get("ldhName") or "").lower().rstrip(".") for ns in data.get("nameservers", []) if ns.get("ldhName")})
    sdns = data.get("secureDNS") or {}
    if "delegationSigned" in sdns:
        info["dnssec"] = "Signed (delegation signed)" if sdns["delegationSigned"] else "Unsigned"
    for entity in _walk(data.get("entities")):
        roles = entity.get("roles") or []
        if "registrar" in roles and not info["registrar"]:
            info["registrar"] = _text(_vcard(entity, "fn")) or None
            for pid in entity.get("publicIds") or []:
                if "iana" in (pid.get("type") or "").lower():
                    info["iana_id"] = pid.get("identifier")
        if "abuse" in roles:
            info["abuse_email"] = info["abuse_email"] or _text(_vcard(entity, "email")) or None
            info["abuse_phone"] = info["abuse_phone"] or _text(_vcard(entity, "tel")).replace("tel:", "") or None
        if "registrant" in roles:
            org = _vcard(entity, "org") or _vcard(entity, "fn")
            info["registrant_org"] = privacy_value(org)
            country = _country(entity)
            info["registrant_country"] = privacy_value(country)
    return info


def finalize(info: dict) -> dict:
    info["days_until_expiry"] = days_until(info.get("expires"))
    info["age"] = age_text(info.get("created"))
    for key in ("created", "updated", "expires"):
        if info.get(key) is not None and not isinstance(info[key], str):
            info[key + "_text"] = fmt(info[key])
            info[key] = info[key].isoformat()
    return info


def find_rdap_base(tld: str, client: httpx.Client) -> str | None:
    if "services" not in _cache:
        resp = client.get(BOOTSTRAP_URL)
        resp.raise_for_status()
        _cache["services"] = resp.json()["services"]
    for tlds, urls in _cache["services"]:
        if tld in tlds:
            https = [u for u in urls if u.startswith("https")]
            base = (https or urls)[0]
            return base if base.endswith("/") else base + "/"
    return None


def lookup_domain(domain: str, timeout: float = 10.0, client: httpx.Client | None = None) -> dict:
    errors: list[str] = []
    candidates = candidate_domains(domain)
    own_client = client is None
    client = client or httpx.Client(timeout=timeout, follow_redirects=True,
                                    headers={"User-Agent": "DomainXPro/1.0", "Accept": "application/rdap+json, application/json"})
    try:
        base = find_rdap_base(domain.rsplit(".", 1)[-1], client)
        if base:
            for cand in candidates:
                resp = client.get(base + "domain/" + cand)
                if resp.status_code == 200:
                    return finalize(parse_rdap(resp.json(), cand))
                if resp.status_code == 404:
                    continue
                errors.append(f"RDAP server returned HTTP {resp.status_code}")
                break
            else:
                errors.append("The domain was not found in RDAP")
        else:
            errors.append(f"No public RDAP service is registered for .{domain.rsplit('.', 1)[-1]}")
    except (httpx.HTTPError, ValueError, KeyError) as exc:
        errors.append(f"RDAP server unavailable ({exc.__class__.__name__})")
    finally:
        if own_client:
            client.close()
    who = whois_service.lookup(candidates[-1], min(timeout, 8.0))
    if who.get("found"):
        info = empty_info()
        info.update(source=who["source"], queried_domain=who["queried_domain"], registrar=who["registrar"], iana_id=who["iana_id"],
                    created=who["created"], updated=who["updated"], expires=who["expires"],
                    status=who["status"], nameservers=who["nameservers"])
        if who["org"]:
            info["registrant_org"] = privacy_value(who["org"])
        if who["country"]:
            info["registrant_country"] = privacy_value(who["country"])
        info["note"] += " Data obtained through WHOIS fallback; RDAP was unavailable (" + "; ".join(errors) + ")."
        return finalize(info)
    errors.append(who.get("error") or "WHOIS lookup failed")
    info = empty_info()
    info["error"] = "; ".join(errors)
    return finalize(info)
