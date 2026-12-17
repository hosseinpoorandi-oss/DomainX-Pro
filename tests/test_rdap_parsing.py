from app.services import rdap_service, whois_service

SAMPLE = {
    "ldhName": "EXAMPLE.COM",
    "status": ["client transfer prohibited"],
    "events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
               {"eventAction": "last changed", "eventDate": "2024-08-14T07:01:34Z"},
               {"eventAction": "expiration", "eventDate": "2030-08-13T04:00:00Z"}],
    "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}, {"ldhName": "B.IANA-SERVERS.NET"}],
    "secureDNS": {"delegationSigned": True},
    "entities": [
        {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar, Inc."]]],
         "publicIds": [{"type": "IANA Registrar ID", "identifier": "376"}],
         "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["email", {}, "text", "abuse@registrar.example"], ["tel", {}, "uri", "tel:+1.5555550100"]]]}]},
        {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "REDACTED FOR PRIVACY"], ["org", {}, "text", ["REDACTED FOR PRIVACY"]]]]},
    ],
}


def test_parse_rdap():
    info = rdap_service.finalize(rdap_service.parse_rdap(SAMPLE, "example.com"))
    assert info["registrar"] == "Example Registrar, Inc." and info["iana_id"] == "376"
    assert info["nameservers"] == ["a.iana-servers.net", "b.iana-servers.net"]
    assert info["dnssec"].startswith("Signed")
    assert info["abuse_email"] == "abuse@registrar.example" and info["abuse_phone"] == "+1.5555550100"
    assert info["registrant_org"] == rdap_service.REDACTED
    assert info["registrant_country"] == rdap_service.NOT_PUBLIC
    assert info["created_text"] == "1995-08-14 04:00 UTC" and info["days_until_expiry"] is not None and info["age"]


def test_privacy_values():
    assert rdap_service.privacy_value(None) == rdap_service.NOT_PUBLIC
    assert rdap_service.privacy_value("Data Redacted") == rdap_service.REDACTED
    assert rdap_service.privacy_value("Acme Ltd") == "Acme Ltd"


def test_parse_whois_ir_style():
    text = "% IRNIC\ndomain: example.ir\nnserver: NS1.EXAMPLE.COM\nnserver: ns2.example.com\nlast-updated: 2024-01-02\nexpire-date: 2030-05-06\n"
    d = whois_service.parse_whois(text)
    assert d["nameservers"] == ["ns1.example.com", "ns2.example.com"]
    assert d["expires"].year == 2030 and d["updated"].month == 1


def test_parse_whois_generic():
    text = "Domain Name: EXAMPLE.COM\nRegistrar: Foo Registrar\nRegistrar IANA ID: 99\nCreation Date: 2001-02-03T00:00:00Z\nRegistry Expiry Date: 2031-02-03T00:00:00Z\nName Server: NS.FOO.NET\nDomain Status: clientTransferProhibited https://icann.org/epp\n"
    d = whois_service.parse_whois(text)
    assert d["registrar"] == "Foo Registrar" and d["iana_id"] == "99" and d["status"] == ["clientTransferProhibited"]


def test_lookup_falls_back_to_whois(monkeypatch):
    import httpx
    monkeypatch.setattr(rdap_service, "find_rdap_base", lambda tld, c: None)
    monkeypatch.setattr(whois_service, "lookup", lambda d, t=8: {"found": True, "source": "WHOIS (x)", "queried_domain": d, "registrar": None, "iana_id": None,
                        "created": None, "updated": None, "expires": whois_service.parse_whois("expire-date: 2031-01-01")["expires"], "status": [], "nameservers": ["ns1.a.com"], "org": None, "country": None})
    info = rdap_service.lookup_domain("example.ir", client=httpx.Client())
    assert info["source"].startswith("WHOIS") and info["nameservers"] == ["ns1.a.com"] and "RDAP was unavailable" in info["note"]
