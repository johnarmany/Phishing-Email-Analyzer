# language: Python 3.10+, file: analyzer/parser.py
# *static parse only — nothing is fetched, rendered, or executed*

from __future__ import annotations
import email
import email.policy
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import parseaddr
from urllib.parse import urlsplit
from html import unescape
from html.parser import HTMLParser
import re


@dataclass
class ParsedURL:
    raw: str
    scheme: str = ""
    host: str = ""
    subdomain: str = ""
    domain: str = ""
    port: int | None = None
    path: str = ""
    query: str = ""
    anchor_text: str = ""       # visible text when found inside <a>
    source: str = "body"        # "plain" | "html" | "header"


@dataclass
class ParsedEmail:
    raw_headers: dict[str, str] = field(default_factory=dict)
    from_header: str = ""
    from_display: str = ""
    from_addr: str = ""
    from_domain: str = ""
    reply_to: str = ""
    reply_to_domain: str = ""
    subject: str = ""
    body_plain: str = ""
    body_html: str = ""
    urls: list[ParsedURL] = field(default_factory=list)
    attachments: list[str] = field(default_factory=list)
    auth_results: dict[str, str] = field(default_factory=dict)  # spf, dkim, dmarc


class _AnchorExtractor(HTMLParser):
    """Collects <a href=...>text</a> pairs without rendering."""

    def __init__(self):
        super().__init__()
        self._href: str | None = None
        self._text: list[str] = []
        self.pairs: list[tuple[str, str]] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            for k, v in attrs:
                if k.lower() == "href":
                    self._href = v or ""
                    self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href is not None:
            self.pairs.append((self._href, "".join(self._text).strip()))
            self._href = None
            self._text = []


# Common two-part public suffixes, so "shop.amazon.co.uk" -> "amazon.co.uk".
# A small built-in list, not the full Public Suffix List.
_SECOND_LEVEL = {"co", "com", "net", "org", "gov", "edu", "ac"}
_IPV4_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")


def registrable_domain(host: str) -> str:
    """'a.b.example.com' -> 'example.com'; IPs and single labels are returned as is."""
    host = (host or "").lower().rstrip(".")
    if _IPV4_RE.fullmatch(host) or ":" in host:
        return host
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in _SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _decompose_url(raw: str, source: str, anchor: str = "") -> ParsedURL:
    raw = (raw or "").strip().strip("<>\"'")
    u = ParsedURL(raw=raw, source=source, anchor_text=anchor)
    try:
        # "www.site.com/x" has no scheme; without "//" the host would be lost
        sp = urlsplit("//" + raw if raw.lower().startswith("www.") else raw)
        u.scheme = sp.scheme
        u.host = (sp.hostname or "").lower()
        u.path = sp.path
        u.query = sp.query
        if u.host:
            u.domain = registrable_domain(u.host)
            u.subdomain = u.host[:-len(u.domain)].rstrip(".")
        u.port = sp.port  # last: raises ValueError on an invalid port
    except ValueError:
        pass
    return u


_URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+", re.IGNORECASE)


def _find_urls(text: str) -> list[str]:
    return [m.rstrip(".,;:!?") for m in _URL_RE.findall(text)]


def _extract_urls(parsed: ParsedEmail) -> list[ParsedURL]:
    urls: list[ParsedURL] = []
    if parsed.body_html:
        ex = _AnchorExtractor()
        try:
            ex.feed(parsed.body_html)
        except Exception:
            pass
        for href, text in ex.pairs:
            urls.append(_decompose_url(href, "html", text))
        # URLs outside links (images, forms); skip ones already covered by an <a>
        covered = {h.strip() for h, _ in ex.pairs}
        for _, text in ex.pairs:
            covered.update(_find_urls(text))
        for m in _find_urls(unescape(parsed.body_html)):
            if m not in covered:
                urls.append(_decompose_url(m, "html"))
    if parsed.body_plain:
        for m in _find_urls(parsed.body_plain):
            urls.append(_decompose_url(m, "plain"))
    # dedupe by (raw, anchor, source) preserving order
    seen, out = set(), []
    for u in urls:
        key = (u.raw.lower(), u.anchor_text.lower(), u.source)
        if key not in seen:
            seen.add(key)
            out.append(u)
    return out


def _parse_auth_results(header_value: str) -> dict[str, str]:
    results: dict[str, str] = {}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"{mech}\s*=\s*(\w+)", header_value or "", re.IGNORECASE)
        if m:
            results[mech] = m.group(1).lower()
    return results


def _part_text(part: EmailMessage) -> str:
    """Decoded text of one part. Never raises, so a broken part can't hide the body."""
    payload = part.get_payload()
    if isinstance(payload, str) and not payload.isascii():
        try:
            payload.encode("utf-8")
            return payload  # already-decoded text (e.g. a raw Arabic UTF-8 body)
        except UnicodeEncodeError:
            pass            # undecoded bytes: use the declared charset below
    try:
        return part.get_content()
    except Exception:
        data = part.get_payload(decode=True) or b""
        return data.decode("utf-8", errors="replace")


_HEADER_RE = re.compile(r"(?:From |[!-9;-~]+:)")


def _strip_preamble(text: str) -> str:
    """Drop blank and '#' comment lines before the headers; one stray line
    there makes the email module treat every header as body text."""
    text = text.lstrip("\ufeff")
    lines = text.split("\n")
    i = 0
    while i < len(lines) and (not lines[i].strip() or lines[i].startswith("#")):
        i += 1
    if i and i < len(lines) and _HEADER_RE.match(lines[i]):
        return "\n".join(lines[i:])
    return text


def parse_email(raw: str | bytes) -> ParsedEmail:
    """Parse pasted text, or the exact bytes of an .eml file."""
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            pass  # legacy 8-bit charset: let the email module decode it
    if isinstance(raw, str):
        raw = _strip_preamble(raw.replace("\r\n", "\n"))
        msg = email.message_from_string(raw, policy=email.policy.default)
    else:
        msg = email.message_from_bytes(raw, policy=email.policy.default)
    parsed = ParsedEmail()

    for k, v in msg.items():
        k_lower = k.lower()
        if k_lower in parsed.raw_headers:
            continue
        parsed.raw_headers[k_lower] = str(v)

    parsed.from_header = msg.get("From", "") or ""
    name, addr = parseaddr(parsed.from_header)
    parsed.from_display = name
    parsed.from_addr = addr.lower()
    parsed.from_domain = addr.split("@")[-1].lower() if "@" in addr else ""

    rt = msg.get("Reply-To", "") or ""
    _, rt_addr = parseaddr(rt)
    parsed.reply_to = rt
    parsed.reply_to_domain = rt_addr.split("@")[-1].lower() if "@" in rt_addr else ""

    parsed.subject = msg.get("Subject", "") or ""

    auth = msg.get("Authentication-Results", "") or ""
    parsed.auth_results = _parse_auth_results(auth)
    if "spf" not in parsed.auth_results:
        spf = msg.get("Received-SPF", "") or ""
        if spf:
            parsed.auth_results["spf"] = spf.split()[0].lower()

    # walk parts
    if msg.is_multipart():
        for part in msg.walk():
            ctype = part.get_content_type()
            disp = (part.get_content_disposition() or "").lower()
            if ctype == "text/plain" and disp != "attachment":
                parsed.body_plain += _part_text(part)
            elif ctype == "text/html" and disp != "attachment":
                parsed.body_html += _part_text(part)
            elif disp == "attachment" or part.get_filename():
                fn = part.get_filename() or ctype
                parsed.attachments.append(fn)
    else:
        ctype = msg.get_content_type()
        if ctype == "text/html":
            parsed.body_html = _part_text(msg)
        elif ctype.startswith("text/"):
            parsed.body_plain = _part_text(msg)
        if msg.get_filename():
            parsed.attachments.append(msg.get_filename())

    parsed.urls = _extract_urls(parsed)
    return parsed