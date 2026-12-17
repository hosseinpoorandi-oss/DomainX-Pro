from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.services import ssl_service
from app.utils import dates


def test_parse_ssl_date():
    dt = dates.parse_ssl_date("Jun  1 12:00:00 2026 GMT")
    assert (dt.year, dt.month, dt.day, dt.hour) == (2026, 6, 1, 12) and dt.tzinfo is not None


def test_parse_datetime_formats():
    assert dates.parse_datetime("2030-05-06T01:02:03Z").year == 2030
    assert dates.parse_datetime("2030-05-06").month == 5
    assert dates.parse_datetime("06-May-2030").day == 6
    assert dates.parse_datetime("garbage") is None and dates.parse_datetime(None) is None


def test_days_until_and_age():
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert dates.days_until(now + timedelta(days=10, hours=1), now) == 10
    assert dates.days_until(now - timedelta(days=2), now) == -2
    assert dates.age_text(datetime(2020, 3, 1, tzinfo=timezone.utc), now) == "5 year(s), 10 month(s)"


def test_hostname_matching():
    assert ssl_service.hostname_matches("www.example.com", ["*.example.com"])
    assert not ssl_service.hostname_matches("example.com", ["*.example.com"])
    assert not ssl_service.hostname_matches("a.b.example.com", ["*.example.com"])
    assert ssl_service.hostname_matches("Example.com.", ["example.com"])


def test_parse_certificate():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test CA")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=45))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("example.com"), x509.DNSName("*.example.com")]), False)
            .sign(key, hashes.SHA256()))
    info = ssl_service.parse_certificate(cert.public_bytes(serialization.Encoding.DER), "www.example.com")
    assert info["hostname_match"] and info["days_left"] in (44, 45) and not info["expired"]
    assert info["fingerprint_sha256"].count(":") == 31


def test_security_headers():
    res = ssl_service.security_headers({"Strict-Transport-Security": "max-age=31536000", "X-Content-Type-Options": "nosniff"})
    by = {h["name"]: h for h in res["headers"]}
    assert by["HSTS"]["level"] == "ok" and by["X-Content-Type-Options"]["level"] == "ok"
    assert by["Content-Security-Policy"]["present"] is False and by["Referrer-Policy"]["level"] == "warn"
    short = ssl_service.security_headers({"strict-transport-security": "max-age=60"})
    assert short["headers"][0]["level"] == "warn"
