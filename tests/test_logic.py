from app.core.summary import build_summary, findings
from app.reports import exporter
from app.services import network_service as net, tech_service

RESULT = {"domain": "example.com", "unicode_domain": "example.com", "timestamp": "2026-01-01 10:00:00 UTC", "sections": {
    "dns": {"timestamp": "t", "resolver": "x", "records": {"A": {"records": [{"value": "1.2.3.4", "ttl": 60}], "duration_ms": 20.0, "error": None, "resolver": "x", "timestamp": "t"}, "AAAA": {"records": [], "error": None}}, "ptr": [],
            "dnssec": {"explanation": "none"}, "email_auth": {"spf": {}, "dmarc": {}, "dkim": []}},
    "page": {"status": 200, "reason": "OK", "total_ms": 300.0, "ttfb_ms": 100.0, "size_bytes": 10, "headers": {}, "redirects": 0, "timestamp": "t", "url": "u"},
    "ssl": {"status": "warn", "status_text": "Valid, expires in 10 days", "valid_until": "2026-01-11 00:00 UTC", "days_left": 10, "timestamp": "t"},
    "domain": {"expires_text": "2026-01-05 00:00 UTC", "days_until_expiry": 4, "status": ["ok"], "timestamp": "t", "nameservers": []},
    "security": {"headers": [{"name": "HSTS", "header": "Strict-Transport-Security", "present": False, "value": None, "level": "warn", "note": "missing"}], "timestamp": "t"},
    "tech": {"technologies": [{"name": "nginx", "category": "Web Server", "status": "Detected", "confidence": "High", "evidence": "e"}], "not_detected_categories": ["CMS"], "timestamp": "t", "note": "n"},
}}


def test_summary_levels():
    c = build_summary(RESULT)
    assert c["ipv4"]["value"] == "1.2.3.4" and c["ipv6"]["value"] == "Not Found" and c["ipv6"]["level"] == "unknown"
    assert c["website"]["level"] == "ok" and c["ssl"]["level"] == "warn" and c["dom_exp"]["level"] == "bad"
    assert c["server"]["value"] == "nginx"
    assert any("Domain Expiration" in f for f in findings(RESULT))


def test_summary_handles_empty_result():
    c = build_summary({"sections": {}})
    assert c["http"]["level"] == "unknown" and c["dom_exp"]["value"] == "Not Available"


def test_exports_contain_only_collected_data():
    text, csv_, html_ = exporter.to_text(RESULT), exporter.to_csv(RESULT), exporter.to_html(RESULT)
    assert "1.2.3.4" in text and "1.2.3.4" in csv_ and "<table" in html_
    assert "Repeated Performance Test" not in text  # no performance run was executed
    assert exporter.to_json(RESULT).startswith("{")


def test_latency_stats():
    s = net.latency_stats([10, 20, 40], 4)
    assert (s["min"], s["avg"], s["max"]) == (10, 23.33, 40) and s["loss_pct"] == 25.0 and s["jitter"] == 15.0
    assert net.latency_stats([], 4)["loss_pct"] == 100.0


def test_parse_ping_output():
    win = "Reply from 1.1.1.1: bytes=32 time=12ms TTL=57\nReply from 1.1.1.1: bytes=32 time<1ms TTL=57\nRequest timed out."
    assert net.parse_ping_times(win) == [12.0, 1.0]
    assert net.parse_ping_times("64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=11.4 ms") == [11.4]


def test_tech_detection_never_invents():
    headers = {"server": "nginx", "x-powered-by": "PHP/8.2", "cf-ray": "abc"}
    body = '<html><head><meta name="generator" content="WordPress 6.4"><link href="/wp-content/themes/x/style.css"><script src="https://cdn.jsdelivr.net/npm/bootstrap@5/dist/js/bootstrap.min.js"></script></head></html>'
    res = tech_service.detect(headers, body, [])
    names = {t["name"]: t for t in res["technologies"]}
    assert names["WordPress"]["status"] == "Detected" and names["WordPress"]["confidence"] == "High"
    assert {"Nginx", "PHP", "Cloudflare", "Bootstrap"} <= set(names)
    assert "React" not in names and "Angular" not in names
    assert "Frontend Framework" in res["not_detected_categories"]
    assert tech_service.detect({}, "", [])["technologies"] == []
