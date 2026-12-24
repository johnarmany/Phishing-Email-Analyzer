# language: Python 3.10+, file: analyzer/rules.py
# *each rule: id, description, points, check(parsed) -> evidence string | None*

from __future__ import annotations
from dataclasses import dataclass
from html import unescape
from typing import Callable, Optional
import re
from .parser import ParsedEmail, ParsedURL, registrable_domain

CheckFn = Callable[[ParsedEmail], Optional[str]]


@dataclass
class Rule:
    rule_id: str
    description: str
    points: int
    check: CheckFn


@dataclass
class RuleHit:
    rule_id: str
    description: str
    points: int
    evidence: str


# Brand name -> domains that brand really sends from. Subdomains are accepted.
# Extend this when a legitimate regional domain gets flagged.
BRAND_DOMAINS = {
    "paypal": ["paypal.com"],
    "amazon": ["amazon.com", "amazon.eg", "amazon.sa", "amazon.ae", "amazon.co.uk",
               "amazon.de", "amazon.fr", "amazon.it", "amazon.es", "amazon.in",
               "amazon.ca", "amazon.co.jp", "amazon.com.au"],
    "apple": ["apple.com"],
    "microsoft": ["microsoft.com", "microsoftonline.com", "office.com"],
    "google": ["google.com", "youtube.com"],
    "netflix": ["netflix.com"],
    "chase": ["chase.com"],
    "wells fargo": ["wellsfargo.com"],
    "citibank": ["citibank.com", "citi.com"],
    "facebook": ["facebook.com", "facebookmail.com", "meta.com"],
    "instagram": ["instagram.com"],
    "linkedin": ["linkedin.com"],
    "dhl": ["dhl.com", "dhl.de"],
    "fedex": ["fedex.com"],
    "ups": ["ups.com"],
    "irs": ["irs.gov"],
    "hmrc": ["hmrc.gov.uk"],
}

SHORTENERS = {
    "bit.ly", "t.co", "goo.gl", "tinyurl.com", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy",
}

SUSPICIOUS_EXT = {".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".com",
                  ".pif", ".jar", ".html", ".htm", ".docm", ".xlsm", ".pptm"}

CREDENTIAL_WORDS = [
    "password", "verify account", "verify your account", "login",
    "sign in", "bank details", "card number", "credit card",
    "gift card", "ssn", "social security", "pin code", "otp",
    "confirm your identity", "update billing",
]

URGENCY_WORDS = [
    "immediately", "urgent", "suspended", "within 24 hours", "act now",
    "final notice", "expires today", "account locked", "verify now",
    "last warning", "unusual activity",
]

GENERIC_GREETINGS = [
    "dear customer", "dear user", "dear valued customer", "dear member",
    "hello user", "dear account holder",
]


def _all_text(p: ParsedEmail) -> str:
    return " ".join([p.subject, p.body_plain, _visible(p.body_html)]).lower()


def _visible(html: str) -> str:
    """HTML body without tags, so attribute names don't count as wording."""
    html = re.sub(r"(?is)<(script|style)\b.*?</\1\s*>|<!--.*?-->", " ", html)
    text = unescape(re.sub(r"<[^>]*>", " ", html))
    return re.sub(r"\s+", " ", text)


def _find_word(words: list[str], text: str) -> Optional[str]:
    """First whole-word match: 'otp' must not match 'footpath'."""
    text = re.sub(r"\s+", " ", text)
    for w in words:
        if re.search(rf"(?<!\w){re.escape(w)}(?!\w)", text):
            return w
    return None


def _is_official(domain: str, official: list[str]) -> bool:
    return any(domain == d or domain.endswith("." + d) for d in official)


def check_reply_to_mismatch(p: ParsedEmail) -> Optional[str]:
    if p.reply_to_domain and p.from_domain and p.reply_to_domain != p.from_domain:
        return f"From domain '{p.from_domain}' vs Reply-To domain '{p.reply_to_domain}'"
    return None


def check_brand_display_mismatch(p: ParsedEmail) -> Optional[str]:
    disp = (p.from_display or "").lower()
    dom = p.from_domain or ""
    for brand, official in BRAND_DOMAINS.items():
        pattern = brand.replace(" ", r"\s*")
        if re.search(rf"\b{pattern}\b", disp) and not _is_official(dom, official):
            return f"Display name '{p.from_display}' uses '{brand}' but domain is '{dom}'"
    # generic word: no official domain to compare with
    if re.search(r"\bbank\b", disp) and "bank" not in dom:
        return f"Display name '{p.from_display}' claims to be a bank but domain is '{dom}'"
    return None


def check_ip_host(p: ParsedEmail) -> Optional[str]:
    for u in p.urls:
        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", u.host or ""):
            return f"URL uses raw IP host: {u.raw}"
    return None


def check_excessive_subdomains(p: ParsedEmail) -> Optional[str]:
    for u in p.urls:
        if u.subdomain and len(u.subdomain.split(".")) >= 3:
            return f"URL has {len(u.subdomain.split('.'))} subdomains: {u.raw}"
        # paypal.com.evil.example: a real brand domain placed in front of another one
        for official in BRAND_DOMAINS.values():
            for d in official:
                if re.search(rf"(^|\.){re.escape(d)}$", u.subdomain):
                    return f"'{d}' is only a subdomain of '{u.domain}': {u.raw}"
    return None


def check_at_in_url(p: ParsedEmail) -> Optional[str]:
    for u in p.urls:
        if "@" in u.raw.split("://", 1)[-1].split("/", 1)[0]:
            return f"URL contains '@' authority trick: {u.raw}"
    return None


def check_punycode(p: ParsedEmail) -> Optional[str]:
    for u in p.urls:
        if (u.host or "").startswith("xn--") or "xn--" in (u.host or ""):
            return f"Punycode/IDN host: {u.raw}"
    return None


def check_unusual_port(p: ParsedEmail) -> Optional[str]:
    for u in p.urls:
        if u.port and u.port not in (80, 443):
            return f"Unusual port {u.port}: {u.raw}"
    return None


def check_long_path(p: ParsedEmail) -> Optional[str]:
    for u in p.urls:
        if len(u.path) > 60 or u.path.count("/") > 6:
            return f"Long/obfuscated path ({len(u.path)} chars): {u.raw[:120]}"
    return None


def check_shortener(p: ParsedEmail) -> Optional[str]:
    for u in p.urls:
        if u.domain in SHORTENERS:
            return f"URL shortener domain: {u.domain} ({u.raw})"
    return None


def check_anchor_mismatch(p: ParsedEmail) -> Optional[str]:
    for u in p.urls:
        if u.anchor_text and re.search(r"https?://|www\.", u.anchor_text, re.I):
            # visible text is a URL; compare domains (www.site.com == site.com)
            m = re.search(r"(?:https?://)?([\w.-]+)", u.anchor_text.strip(), re.I)
            anchor_host = registrable_domain(m.group(1)) if m else ""
            if anchor_host and u.host and anchor_host != registrable_domain(u.host):
                return f"Link text '{u.anchor_text}' points to '{u.host}'"
    return None


def check_credential_request(p: ParsedEmail) -> Optional[str]:
    kw = _find_word(CREDENTIAL_WORDS, _all_text(p))
    return f"Credential/payment keyword: '{kw}'" if kw else None


def check_urgency(p: ParsedEmail) -> Optional[str]:
    kw = _find_word(URGENCY_WORDS, _all_text(p))
    return f"Urgency keyword: '{kw}'" if kw else None


def check_generic_greeting(p: ParsedEmail) -> Optional[str]:
    kw = _find_word(GENERIC_GREETINGS, _all_text(p))
    return f"Generic greeting: '{kw}'" if kw else None


def check_suspicious_attachment(p: ParsedEmail) -> Optional[str]:
    for fn in p.attachments:
        lower = fn.lower()
        for ext in SUSPICIOUS_EXT:
            if lower.endswith(ext):
                return f"Suspicious attachment: {fn}"
    return None


def check_auth_failures(p: ParsedEmail) -> Optional[str]:
    ar = p.auth_results
    if not ar:
        return None
    fails = [f"{k}={v}" for k, v in ar.items() if v in ("fail", "softfail", "none")]
    if fails:
        return "Auth failures: " + ", ".join(fails)
    return None


def check_auth_absent(p: ParsedEmail) -> Optional[str]:
    if not p.auth_results:
        return "No Authentication-Results / SPF / DKIM / DMARC headers present"
    return None


RULES: list[Rule] = [
    Rule("R001", "Reply-To domain differs from From domain", 15, check_reply_to_mismatch),
    Rule("R002", "Display name impersonates a known brand", 25, check_brand_display_mismatch),
    Rule("R003", "URL uses raw IP address as host", 20, check_ip_host),
    Rule("R004", "URL has excessive or deceptive subdomains", 15, check_excessive_subdomains),
    Rule("R005", "URL contains '@' authority obfuscation", 20, check_at_in_url),
    Rule("R006", "URL uses punycode / IDN host", 20, check_punycode),
    Rule("R007", "URL uses unusual port", 10, check_unusual_port),
    Rule("R008", "URL has long or obfuscated path", 10, check_long_path),
    Rule("R009", "URL uses a known shortener", 15, check_shortener),
    Rule("R010", "Visible link text differs from href target", 20, check_anchor_mismatch),
    Rule("R011", "Credential or payment request keywords", 25, check_credential_request),
    Rule("R012", "Urgency / pressure language", 15, check_urgency),
    Rule("R013", "Generic greeting (Dear customer...)", 10, check_generic_greeting),
    Rule("R014", "Suspicious attachment extension", 25, check_suspicious_attachment),
    Rule("R015", "Authentication headers report failure", 30, check_auth_failures),
    Rule("R016", "Authentication headers absent", 5, check_auth_absent),
]


_URL_RULE_IDS = {"R003", "R004", "R005", "R006", "R007", "R008", "R009", "R010"}


def url_flags(url: ParsedURL) -> list[Rule]:
    """URL rules that a single link triggers (evaluate() reports only the first link)."""
    one = ParsedEmail(urls=[url])
    return [r for r in RULES if r.rule_id in _URL_RULE_IDS and r.check(one)]


def evaluate(parsed: ParsedEmail) -> list[RuleHit]:
    hits: list[RuleHit] = []
    for rule in RULES:
        ev = rule.check(parsed)
        if ev:
            hits.append(RuleHit(rule.rule_id, rule.description, rule.points, ev))
    return hits