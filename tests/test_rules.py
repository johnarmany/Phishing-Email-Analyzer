# language: Python 3.10+, file: tests/test_rules.py
from pathlib import Path
from analyzer.parser import parse_email, ParsedEmail, ParsedURL
from analyzer.rules import (
    evaluate, check_reply_to_mismatch, check_brand_display_mismatch,
    check_ip_host, check_excessive_subdomains, check_at_in_url,
    check_punycode, check_unusual_port, check_long_path, check_shortener,
    check_anchor_mismatch, check_credential_request, check_urgency,
    check_generic_greeting, check_suspicious_attachment,
    check_auth_failures, check_auth_absent,
)

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def _sample(name: str):
    return parse_email((SAMPLES / name).read_text(encoding="utf-8"))


def _blank() -> ParsedEmail:
    return ParsedEmail()


def test_benign_has_no_high_risk_hits():
    hits = evaluate(_sample("benign_newsletter.eml"))
    ids = {h.rule_id for h in hits}
    # benign sample should not trigger the impersonation/credential/urgency rules
    assert "R002" not in ids
    assert "R011" not in ids
    assert "R012" not in ids
    assert "R015" not in ids
    # auth headers are present and pass — R016 must not fire
    assert "R016" not in ids


def test_phishing_triggers_expected_rules():
    hits = evaluate(_sample("phishing_sample.eml"))
    ids = {h.rule_id for h in hits}
    assert {"R001", "R002", "R004", "R010", "R011", "R012", "R013", "R016"}.issubset(ids)


def test_reply_to_mismatch():
    p = _blank(); p.from_domain = "a.example"; p.reply_to_domain = "b.example"
    assert check_reply_to_mismatch(p)
    p.reply_to_domain = "a.example"
    assert check_reply_to_mismatch(p) is None


def test_brand_display_mismatch():
    p = _blank(); p.from_display = "PayPal Security"; p.from_domain = "paypal-verify.example"
    assert check_brand_display_mismatch(p)
    p.from_domain = "paypal.com"
    assert check_brand_display_mismatch(p) is None


def test_ip_host():
    p = _blank(); p.urls = [ParsedURL(raw="http://1.2.3.4/x", host="1.2.3.4")]
    assert check_ip_host(p)
    p.urls = [ParsedURL(raw="https://example.com/x", host="example.com")]
    assert check_ip_host(p) is None


def test_excessive_subdomains():
    p = _blank(); p.urls = [ParsedURL(raw="https://a.b.c.example.com/", host="a.b.c.example.com", subdomain="a.b.c")]
    assert check_excessive_subdomains(p)
    p.urls = [ParsedURL(raw="https://www.example.com/", host="www.example.com", subdomain="www")]
    assert check_excessive_subdomains(p) is None


def test_at_in_url():
    p = _blank(); p.urls = [ParsedURL(raw="http://evil.example@good.example/")]
    assert check_at_in_url(p)
    p.urls = [ParsedURL(raw="https://good.example/login")]
    assert check_at_in_url(p) is None


def test_punycode():
    p = _blank(); p.urls = [ParsedURL(raw="https://xn--paypa-4ve.example/", host="xn--paypa-4ve.example")]
    assert check_punycode(p)
    p.urls = [ParsedURL(raw="https://paypal.com/", host="paypal.com")]
    assert check_punycode(p) is None


def test_unusual_port():
    p = _blank(); p.urls = [ParsedURL(raw="https://example.com:8443/", host="example.com", port=8443)]
    assert check_unusual_port(p)
    p.urls = [ParsedURL(raw="https://example.com:443/", host="example.com", port=443)]
    assert check_unusual_port(p) is None


def test_long_path():
    p = _blank(); p.urls = [ParsedURL(raw="https://example.com/" + "a" * 80, path="/" + "a" * 80)]
    assert check_long_path(p)
    p.urls = [ParsedURL(raw="https://example.com/short", path="/short")]
    assert check_long_path(p) is None


def test_shortener():
    p = _blank(); p.urls = [ParsedURL(raw="https://bit.ly/abc", host="bit.ly", domain="bit.ly")]
    assert check_shortener(p)
    p.urls = [ParsedURL(raw="https://example.com/", host="example.com", domain="example.com")]
    assert check_shortener(p) is None


def test_anchor_mismatch():
    p = _blank()
    p.urls = [ParsedURL(raw="https://evil.example/x", host="evil.example",
                        anchor_text="https://paypal.com/verify")]
    assert check_anchor_mismatch(p)
    p.urls = [ParsedURL(raw="https://paypal.com/x", host="paypal.com",
                        anchor_text="https://paypal.com/x")]
    assert check_anchor_mismatch(p) is None


def test_credential_request():
    p = _blank(); p.body_plain = "Please confirm your password to verify account"
    assert check_credential_request(p)
    p.body_plain = "Thanks for your order"
    assert check_credential_request(p) is None


def test_urgency():
    p = _blank(); p.subject = "URGENT: account suspended"
    assert check_urgency(p)
    p.subject = "Monthly newsletter"
    assert check_urgency(p) is None


def test_generic_greeting():
    p = _blank(); p.body_plain = "Dear customer, welcome"
    assert check_generic_greeting(p)
    p.body_plain = "Hello Alice, welcome"
    assert check_generic_greeting(p) is None


def test_suspicious_attachment():
    p = _blank(); p.attachments = ["invoice.exe"]
    assert check_suspicious_attachment(p)
    p.attachments = ["invoice.pdf"]
    assert check_suspicious_attachment(p) is None


def test_auth_failures():
    p = _blank(); p.auth_results = {"spf": "fail", "dkim": "none"}
    assert check_auth_failures(p)
    p.auth_results = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    assert check_auth_failures(p) is None


def test_auth_absent():
    p = _blank(); p.auth_results = {}
    assert check_auth_absent(p)
    p.auth_results = {"spf": "pass"}
    assert check_auth_absent(p) is None