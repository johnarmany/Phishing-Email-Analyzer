# language: Python 3.10+, file: tests/test_parser.py
from pathlib import Path
from analyzer.parser import parse_email, _decompose_url

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def _read(name: str) -> str:
    return (SAMPLES / name).read_text(encoding="utf-8")


def test_parse_benign_basic_fields():
    p = parse_email(_read("benign_newsletter.eml"))
    assert p.from_addr == "newsletter@acmegardens.example"
    assert p.from_domain == "acmegardens.example"
    assert p.from_display == "Acme Garden Weekly"
    assert p.reply_to_domain == "acmegardens.example"
    assert "pruning roses" in p.subject.lower()
    assert p.auth_results.get("spf") == "pass"
    assert p.auth_results.get("dkim") == "pass"
    assert p.auth_results.get("dmarc") == "pass"


def test_parse_benign_urls():
    p = parse_email(_read("benign_newsletter.eml"))
    hosts = {u.host for u in p.urls}
    assert "acmegardens.example" in hosts
    assert any("/guides/rose-pruning" in u.path for u in p.urls)


def test_parse_phishing_fields():
    p = parse_email(_read("phishing_sample.eml"))
    assert p.from_domain == "paypal-verify-account.example"
    assert p.reply_to_domain == "mail-paypal-check.example"
    assert p.from_display.lower().startswith("paypal")
    assert p.auth_results == {}


def test_parse_phishing_html_anchor():
    p = parse_email(_read("phishing_sample.eml"))
    anchors = [u for u in p.urls if u.anchor_text]
    assert anchors, "expected at least one anchor from HTML body"
    a = anchors[0]
    assert a.anchor_text.startswith("https://paypal.com")
    assert "account-review-portal" in a.host


def test_parse_phishing_plain_and_html_body():
    p = parse_email(_read("phishing_sample.eml"))
    assert "dear customer" in p.body_plain.lower()
    assert "<a href" in p.body_html.lower()


def test_decompose_url_components():
    u = _decompose_url("https://paypal.com.account-review-portal.example:8443/login?id=8842", "plain")
    assert u.scheme == "https"
    assert u.host == "paypal.com.account-review-portal.example"
    assert u.port == 8443
    # the domain the attacker registered, not just the last label
    assert u.domain == "account-review-portal.example"
    assert u.subdomain == "paypal.com"
    assert u.path == "/login"
    assert u.query == "id=8842"


def test_decompose_url_ip_host():
    u = _decompose_url("http://192.168.1.10/admin", "plain")
    assert u.host == "192.168.1.10"