import pytest

from app.utils.validation import ValidationError, candidate_domains, normalize_target


@pytest.mark.parametrize("raw,domain", [("google.com", "google.com"), ("https://Google.com/path?q=1", "google.com"),
                                        ("  khalaghst.ir  ", "khalaghst.ir"), ("http://seoirani.ir.", "seoirani.ir"),
                                        ("sub.example.co.uk", "sub.example.co.uk")])
def test_valid(raw, domain):
    assert normalize_target(raw).domain == domain


def test_idn_converted_to_punycode():
    t = normalize_target("bücher.de")
    assert t.domain == "xn--bcher-kva.de" and t.unicode_domain == "bücher.de"


def test_url_keeps_path_and_scheme():
    t = normalize_target("http://example.com/a?b=1")
    assert t.scheme == "http" and t.url == "http://example.com/a?b=1"


@pytest.mark.parametrize("raw", ["", "   ", "localhost", "exa mple.com", "ftp://example.com", "192.168.1.1", "-bad.com", "a..b.com", "example.123", "x" * 64 + ".com"])
def test_invalid(raw):
    with pytest.raises(ValidationError):
        normalize_target(raw)


def test_candidate_domains():
    assert candidate_domains("a.b.example.com") == ["a.b.example.com", "b.example.com", "example.com"]
    assert candidate_domains("www.example.co.uk")[-1] == "example.co.uk"
    assert candidate_domains("example.ir") == ["example.ir"]
