# Bugs found in review; each test failed before its fix.
import pytest
from analyzer import history
from analyzer.export import actions_for
from analyzer.parser import ParsedEmail, ParsedURL, parse_email, registrable_domain
from analyzer.rules import check_brand_display_mismatch, evaluate, url_flags
from analyzer.scoring import score

HEAD = "From: a <a@x.example>\nAuthentication-Results: x; spf=pass\n"


def ids(raw):
    return {h.rule_id for h in evaluate(parse_email(raw))}


def test_comment_line_before_headers_does_not_hide_them():
    assert parse_email("# note\n\n" + HEAD + "\nhi").from_domain == "x.example"


def test_headerless_text_is_kept_as_body():
    assert "please login" in parse_email("# note\nplease login now").body_plain


@pytest.mark.parametrize("as_bytes", [False, True])
def test_raw_arabic_body_and_subject(as_bytes):
    raw = HEAD + "Subject: مرحبا\nContent-Type: text/plain; charset=utf-8\n\nعزيزي العميل"
    p = parse_email(raw.encode("utf-8") if as_bytes else raw)
    assert p.subject == "مرحبا"
    assert p.body_plain == "عزيزي العميل"


def test_legacy_arabic_charset_file():
    raw = (HEAD + "Content-Type: text/plain; charset=windows-1256\n"
           "Content-Transfer-Encoding: 8bit\n\nعزيزي العميل").encode("windows-1256")
    assert parse_email(raw).body_plain == "عزيزي العميل"


def test_unknown_charset_still_scanned():
    assert "R011" in ids(HEAD + "Content-Type: text/plain; charset=foo-9\n\nyour password")


def test_url_without_scheme_and_trailing_punctuation():
    u = parse_email(HEAD + "\nsee www.bit.ly/abc.").urls[0]
    assert (u.raw, u.domain) == ("www.bit.ly/abc", "bit.ly")


def test_invalid_port_keeps_host():
    assert parse_email(HEAD + "\nhttp://evil.example:99999/x").urls[0].host == "evil.example"


@pytest.mark.parametrize("host,expected", [
    ("www.shop.amazon.co.uk", "amazon.co.uk"), ("mail.bank.com.eg", "bank.com.eg"),
    ("a.b.example.com", "example.com"), ("192.168.1.10", "192.168.1.10"),
])
def test_registrable_domain(host, expected):
    assert registrable_domain(host) == expected


@pytest.mark.parametrize("name,domain,flagged", [
    ("PayPal", "paypal-verify.example", True), ("Wells Fargo", "wf.example", True),
    ("PayPal", "mail.paypal.com", False), ("Startups Weekly", "news.example", False),
    ("Amazon", "amazon.eg", False), ("PayPal", "notpaypal.com", True),
])
def test_brand_rule(name, domain, flagged):
    p = ParsedEmail(from_display=name, from_domain=domain)
    assert bool(check_brand_display_mismatch(p)) is flagged


def test_keywords_match_whole_visible_words():
    assert "R011" not in ids(HEAD + "\nWalk the footpath")
    assert "R011" not in ids(HEAD + "Content-Type: text/html\n\n<input type='password'><p>hi</p>")
    assert "R011" in ids(HEAD + "Content-Type: text/html\n\n<p>your <b>password</b></p>")


def test_www_is_not_an_anchor_mismatch():
    raw = HEAD + "Content-Type: text/html\n\n<a href='https://www.paypal.com/x'>https://paypal.com/x</a>"
    assert "R010" not in ids(raw)
    assert len(parse_email(raw).urls) == 1


def test_url_flags_are_per_link():
    bad = ParsedURL(raw="http://1.2.3.4/x", host="1.2.3.4")
    assert [r.rule_id for r in url_flags(bad)] == ["R003"]
    assert url_flags(ParsedURL(raw="https://ok.example/", host="ok.example")) == []


def test_corrupt_history_is_backed_up(tmp_path):
    f = tmp_path / "history.json"
    f.write_text("{broken", encoding="utf-8")
    p = parse_email(HEAD + "\nhi")
    history.save(score(evaluate(p), parsed=p), path=f)
    assert len(history.load(f)) == 1
    assert (tmp_path / "history.json.bak").read_text(encoding="utf-8") == "{broken"


def test_actions_depend_on_risk():
    assert actions_for("LOW") != actions_for("HIGH")
