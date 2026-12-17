"""TLS certificate analysis and security header checks (read-only, non-intrusive)."""
from __future__ import annotations

import hashlib
import socket
import ssl

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

from app.utils.dates import days_until, fmt, now_iso, utcnow


def hostname_matches(hostname: str, patterns: list[str]) -> bool:
    host = hostname.lower().rstrip(".")
    for pattern in patterns:
        p = pattern.lower().rstrip(".")
        if p == host:
            return True
        if p.startswith("*.") and host.count(".") == p.count(".") and host.endswith(p[1:]):
            return True
    return False


def _name(name: x509.Name) -> str:
    for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME):
        attrs = name.get_attributes_for_oid(oid)
        if attrs:
            return str(attrs[0].value)
    return name.rfc4514_string() or "Unknown"


def _issuer(name: x509.Name) -> str:
    org = name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    cn = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    parts = [str(a[0].value) for a in (org, cn) if a]
    return " / ".join(parts) if parts else "Unknown"


def parse_certificate(der: bytes, hostname: str) -> dict:
    cert = x509.load_der_x509_certificate(der)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san = []
    patterns = san or [_name(cert.subject)]
    not_before, not_after = cert.not_valid_before_utc, cert.not_valid_after_utc
    fp = hashlib.sha256(der).hexdigest().upper()
    return {
        "subject": _name(cert.subject), "issuer": _issuer(cert.issuer), "san": list(san),
        "valid_from": fmt(not_before), "valid_until": fmt(not_after), "valid_until_iso": not_after.isoformat(),
        "days_left": days_until(not_after), "expired": not_after < utcnow(), "not_yet_valid": not_before > utcnow(),
        "hostname_match": hostname_matches(hostname, patterns),
        "fingerprint_sha256": ":".join(fp[i:i + 2] for i in range(0, len(fp), 2)),
        "fingerprint_sha1": cert.fingerprint(hashes.SHA1()).hex().upper(),
    }


def analyze_tls(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    out = {"https_available": False, "tls_version": None, "cipher": None, "alpn": None, "chain_verified": None,
           "chain_error": None, "status": "unknown", "status_text": "Unknown", "error": None, "timestamp": now_iso()}
    der = None
    for verify in (True, False):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        if not verify:
            ctx.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port), timeout=timeout) as raw:
                with ctx.wrap_socket(raw, server_hostname=host) as tls:
                    der = tls.getpeercert(binary_form=True)
                    out.update(https_available=True, tls_version=tls.version(), alpn=tls.selected_alpn_protocol())
                    cipher = tls.cipher()
                    out["cipher"] = cipher[0] if cipher else None
                    if verify:
                        out["chain_verified"] = True
            break
        except ssl.SSLCertVerificationError as exc:
            out["chain_verified"] = False
            out["chain_error"] = getattr(exc, "verify_message", None) or str(exc)
            continue
        except (ssl.SSLError, ConnectionError) as exc:
            out["error"] = f"TLS handshake failed: {exc.__class__.__name__}"
            return out
        except socket.timeout:
            out["error"] = "Connection to port 443 timed out"
            return out
        except socket.gaierror:
            out["error"] = "DNS resolution failed"
            return out
        except OSError as exc:
            out["error"] = f"Could not connect to port {port}: {exc.__class__.__name__}"
            return out
    if not der:
        out["error"] = out["error"] or "No certificate was presented"
        return out
    try:
        out.update(parse_certificate(der, host))
    except ValueError as exc:
        out["error"] = f"Certificate could not be parsed: {exc}"
        return out
    if out["expired"]:
        out.update(status="bad", status_text="Certificate expired")
    elif out["not_yet_valid"]:
        out.update(status="bad", status_text="Certificate not yet valid")
    elif out["chain_verified"] is False:
        out.update(status="bad", status_text="Certificate chain not trusted")
    elif not out["hostname_match"]:
        out.update(status="bad", status_text="Hostname mismatch")
    elif out["days_left"] is not None and out["days_left"] <= 30:
        out.update(status="warn", status_text=f"Valid, expires in {out['days_left']} days")
    else:
        out.update(status="ok", status_text="Valid")
    return out


def security_headers(headers: dict) -> dict:
    h = {k.lower(): v for k, v in (headers or {}).items()}
    rows = []

    hsts = h.get("strict-transport-security")
    level, note = "warn", "Header not set. HSTS tells browsers to always use HTTPS for this host."
    if hsts:
        level, note = "ok", "HSTS is set."
        import re
        m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
        if m and int(m.group(1)) < 15552000:
            level, note = "warn", "HSTS is set but max-age is shorter than 180 days."
    rows.append({"name": "HSTS", "header": "Strict-Transport-Security", "present": bool(hsts), "value": hsts, "level": level, "note": note})

    csp = h.get("content-security-policy")
    rows.append({"name": "Content-Security-Policy", "header": "Content-Security-Policy", "present": bool(csp), "value": csp,
                 "level": "ok" if csp else "warn",
                 "note": "A CSP header is set." if csp else "Header not set. A missing CSP is not a vulnerability by itself; it is one optional hardening layer."})

    xcto = h.get("x-content-type-options")
    ok = bool(xcto) and xcto.strip().lower() == "nosniff"
    rows.append({"name": "X-Content-Type-Options", "header": "X-Content-Type-Options", "present": bool(xcto), "value": xcto,
                 "level": "ok" if ok else "warn", "note": "nosniff is set." if ok else "Header not set or not 'nosniff'."})

    ref = h.get("referrer-policy")
    rows.append({"name": "Referrer-Policy", "header": "Referrer-Policy", "present": bool(ref), "value": ref,
                 "level": "ok" if ref else "warn", "note": "A referrer policy is set." if ref else "Header not set. Browsers apply their default policy."})
    return {"headers": rows, "timestamp": now_iso(),
            "disclaimer": "These checks only inspect response headers. They do not measure the overall security of the website."}
