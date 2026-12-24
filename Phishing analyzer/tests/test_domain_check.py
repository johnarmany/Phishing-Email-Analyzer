# No test here uses the real network: WHOIS, RDAP and DNS are replaced by fakes.
import json
import urllib.error
from datetime import datetime, timedelta, timezone
import pytest
from analyzer import domain_check as dc
from analyzer.parser import parse_email

VERISIGN = """   Domain Name: INLANEFREIGHT.COM
   Registrar WHOIS Server: whois.registrar.amazon
   Creation Date: 2019-08-05T22:43:09Z
   Registry Expiry Date: 2030-08-05T22:43:09Z
   Registrar: Amazon Registrar, Inc.
"""


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(dc, "CACHE_PATH", tmp_path / "cache.json")
    def blocked(*a, **k):
        raise AssertionError("real network used")
    monkeypatch.setattr(dc.socket, "create_connection", blocked)
    monkeypatch.setattr(dc.urllib.request, "urlopen", blocked)


def fake_whois(monkeypatch, answer):
    calls = []
    def q(server, query):
        calls.append((server, query))
        return "refer: whois.verisign-grs.com\ncreated: 1985-01-01\n" if server == "whois.iana.org" else answer
    monkeypatch.setattr(dc, "_whois_query", q)
    return calls


def fail(*a, **k):
    raise dc.LookupFailed("offline")


def test_whois_parsing(monkeypatch):
    calls = fake_whois(monkeypatch, VERISIGN)
    r = dc._whois("inlanefreight.com")
    assert (r["created"], r["expires"], r["registrar"]) == ("2019-08-05", "2030-08-05", "Amazon Registrar, Inc.")
    assert calls[1] == ("whois.verisign-grs.com", "domain inlanefreight.com")


def test_whois_not_registered(monkeypatch):
    fake_whois(monkeypatch, 'No match for domain "FORGOTTEN-CDN.NET".\n')
    assert dc._whois("forgotten-cdn.net") == {"registered": False}


def test_rate_limit_is_not_read_as_unregistered(monkeypatch):
    fake_whois(monkeypatch, "Query rate exceeded, try later\n")
    with pytest.raises(dc.LookupFailed):
        dc._whois("a.com")


@pytest.mark.parametrize("text,expected", [
    ("1997-03-29T05:00:00Z", "1997-03-29"), ("14-Jan-1997", "1997-01-14"),
    ("2020.01.02 10:00:00", "2020-01-02"), ("20200102", "2020-01-02"), ("soon", ""),
])
def test_dates(text, expected):
    assert dc._parse_date(text) == expected


def test_rdap_answer(monkeypatch):
    body = {"events": [{"eventAction": "registration", "eventDate": "2026-12-01T00:00:00Z"}],
            "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Reg Inc"]]]}]}
    class R:
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def read(self, n): return json.dumps(body).encode()
    monkeypatch.setattr(dc.urllib.request, "urlopen", lambda *a, **k: R())
    assert dc._rdap("a.com") == {"registered": True, "created": "2026-12-01", "expires": "", "registrar": "Reg Inc"}


@pytest.mark.parametrize("url,unregistered", [
    ("https://rdap.verisign.com/com/v1/domain/a.com", True), ("https://rdap.org/domain/a.eg", False),
])
def test_rdap_404(monkeypatch, url, unregistered):
    def raise404(*a, **k):
        raise urllib.error.HTTPError(url, 404, "", {}, None)
    monkeypatch.setattr(dc.urllib.request, "urlopen", raise404)
    if unregistered:
        assert dc._rdap("a.com") == {"registered": False}
    else:
        with pytest.raises(dc.LookupFailed):
            dc._rdap("a.eg")


@pytest.mark.parametrize("bad", ["a.com\r\nother", "a b.com", "http://a.com", "localhost", "192.0.2.1", "x.example", "-a.com", ""])
def test_unsafe_or_useless_names_are_rejected(bad):
    with pytest.raises(ValueError):
        dc.normalize(bad)


def test_arabic_domain_is_encoded():
    assert dc.normalize("موقع.com").startswith("xn--")


def test_subdomain_inherits_dmarc(monkeypatch):
    zone = {("_dmarc.shop.com", "TXT"): ["v=DMARC1; p=reject"], ("mail.shop.com", "TXT"): ["x=1", "v=spf1 -all"]}
    monkeypatch.setattr(dc, "_records", lambda n, t: zone.get((n, t), []))
    assert dc._dns("mail.shop.com") == {"mx": [], "spf": "v=spf1 -all", "dmarc": "v=DMARC1; p=reject"}


def test_offline_uses_saved_result(monkeypatch):
    monkeypatch.setattr(dc, "_registration", lambda d: {"registered": True, "created": "2019-08-05"})
    monkeypatch.setattr(dc, "_dns", lambda d: {"mx": ["m.a.com"], "spf": "v=spf1 -all", "dmarc": ""})
    first = dc.check_domain("a.com")
    assert first.saved_parts == []
    monkeypatch.setattr(dc, "_registration", fail)
    monkeypatch.setattr(dc, "_dns", fail)
    again = dc.check_domain("a.com")
    assert again.saved_parts == ["whois", "dns"]
    assert (again.created, again.mx) == ("2019-08-05", ["m.a.com"])
    assert again.whois_checked == first.whois_checked


def test_offline_without_saved_result_adds_no_points(monkeypatch):
    monkeypatch.setattr(dc, "_registration", fail)
    monkeypatch.setattr(dc, "_dns", fail)
    info = dc.check_domain("a.com")
    assert info.whois_error and info.dns_error
    assert dc.domain_hits(info, is_sender=True) == []


def test_scoring():
    day = lambda n: (datetime.now(timezone.utc) - timedelta(days=n)).strftime("%Y-%m-%d")
    pts = lambda **k: {h.rule_id: h.points for h in dc.domain_hits(dc.DomainInfo("a.com", **k), k.get("mx") is None)}
    assert pts(created=day(5), mx=["m"]) == {"D001": 30}
    assert pts(created=day(100), mx=["m"]) == {"D001": 15}
    assert pts(created=day(4000), mx=["m"]) == {}
    assert pts(registered=False, dns_checked="x") == {"D002": 30, "D003": 10, "D004": 10, "D005": 5}


def test_email_domains_order():
    p = parse_email("From: a <a@s.com>\nReply-To: b@r.com\n\nhttps://www.l.com/x http://1.2.3.4/")
    assert dc.email_domains(p) == ["s.com", "r.com", "l.com"]
