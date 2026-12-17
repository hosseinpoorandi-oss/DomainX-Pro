import dns.rdata
import dns.rdataclass
import dns.rdatatype
import pytest

from app.services import dns_service


def rd(rtype, text):
    return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(rtype), text)


def test_txt_strings_joined():
    assert dns_service.rdata_text(rd("TXT", '"v=spf1 include:_spf.example.com " "~all"')) == "v=spf1 include:_spf.example.com ~all"


def test_mx_and_a_text():
    assert dns_service.rdata_text(rd("MX", "10 mail.example.com.")) == "10 mail.example.com."
    assert dns_service.rdata_text(rd("A", "1.2.3.4")) == "1.2.3.4"


def test_custom_resolver_parsing():
    assert dns_service.parse_custom_resolvers("9.9.9.9, 149.112.112.112") == ["9.9.9.9", "149.112.112.112"]
    with pytest.raises(ValueError):
        dns_service.parse_custom_resolvers("not-an-ip")
    with pytest.raises(ValueError):
        dns_service.parse_custom_resolvers("")


def test_build_resolver_presets():
    r, label = dns_service.build_resolver("Cloudflare DNS", "", 5)
    assert r.nameservers == ["1.1.1.1", "1.0.0.1"] and "Cloudflare" in label


def test_dnssec_explanation_and_email_auth(monkeypatch):
    recs = {"DS": {"records": [{"value": "x"}]}, "DNSKEY": {"records": [{"value": "y"}]}}
    assert "appears to be DNSSEC-signed" in dns_service.dnssec_info(recs)["explanation"]
    assert "not present" in dns_service.dnssec_info({})["explanation"]

    def fake_query(name, rtype, *a, **k):
        data = {"_dmarc.example.com": "v=DMARC1; p=reject; rua=mailto:x@example.com", "s1._domainkey.example.com": "v=DKIM1; k=rsa; p=AAAA"}
        v = data.get(name)
        return {"records": [{"value": v, "ttl": 1}] if v else [], "error": None}

    monkeypatch.setattr(dns_service, "query_record", fake_query)
    txt = {"records": [{"value": "v=spf1 -all"}]}
    ea = dns_service.email_auth("example.com", txt, "System Default", "", 3, ["s1", "s2"])
    assert ea["spf"]["present"] and ea["dmarc"]["policy"] == "reject"
    assert [d["present"] for d in ea["dkim"]] == [True, False]
