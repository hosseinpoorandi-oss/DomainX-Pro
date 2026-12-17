import httpx
import pytest

from app.services import http_service


def client_for(handler):
    return httpx.MockTransport(handler)


def test_success_with_redirect_and_cookies():
    def handler(request):
        if request.url.path == "/":
            return httpx.Response(301, headers={"location": "/home"})
        return httpx.Response(200, text="<html>ok</html>", headers={"server": "nginx", "set-cookie": "sid=1; Path=/"})

    page = http_service.fetch_page("https://example.com/", 5, transport=client_for(handler))
    assert page["status"] == 200 and page["redirects"] == 1 and page["headers"]["server"] == "nginx"
    assert "sid" in page["cookies"] and page["ttfb_ms"] is not None and page["size_bytes"] == len("<html>ok</html>")


def test_server_error_is_reported_not_raised():
    page = http_service.fetch_page("https://example.com/", 5, transport=client_for(lambda r: httpx.Response(503, text="down")))
    assert page["status"] == 503 and page["error"] is None


def test_connect_timeout_message():
    def handler(request):
        raise httpx.ConnectTimeout("t", request=request)

    page = http_service.fetch_page("https://example.com/", 1, transport=client_for(handler))
    assert page["status"] is None and page["error"] == "Connection timed out"


def test_dns_failure_message():
    def handler(request):
        raise httpx.ConnectError("[Errno -2] Name or service not known", request=request)

    page = http_service.fetch_page("https://nope.invalid/", 1, transport=client_for(handler))
    assert "DNS resolution failed" in page["error"]


def test_body_truncation():
    page = http_service.fetch_page("https://example.com/", 5, max_bytes=100, transport=client_for(lambda r: httpx.Response(200, content=b"x" * 5000)))
    assert page["truncated"] and page["size_bytes"] <= 5000


def test_https_redirect_check():
    t = client_for(lambda r: httpx.Response(301, headers={"location": "https://example.com/"}))
    assert http_service.check_https_redirect("example.com", 3, transport=t)["redirects_to_https"] is True
    t2 = client_for(lambda r: httpx.Response(200, text="plain"))
    assert http_service.check_https_redirect("example.com", 3, transport=t2)["redirects_to_https"] is False
