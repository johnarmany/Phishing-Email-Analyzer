# language: Python 3.10+, file: analyzer/domain_check.py
# *optional online lookup of a domain: WHOIS age + MX / SPF / DMARC records*
#
# This is passive recon: it asks WHOIS / RDAP registries and the DNS resolver
# about the domain. It never opens the domain's website or any link.
# Equivalent commands:  whois DOMAIN | dig DOMAIN MX | dig DOMAIN TXT | dig _dmarc.DOMAIN TXT

from __future__ import annotations
import json
import os
import re
import socket
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from .parser import ParsedEmail, registrable_domain
from .rules import RuleHit

CACHE_PATH = Path(os.environ.get("PHISH_ANALYZER_DOMAIN_CACHE", "domain_cache.json"))
TIMEOUT = 6
RESERVED_TLDS = {"example", "test", "invalid", "localhost", "local"}
_DOMAIN_RE = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}")


class LookupFailed(Exception):
    """No answer (offline, blocked, timeout). Different from 'record does not exist'."""


@dataclass
class DomainInfo:
    domain: str
    # WHOIS part
    registered: bool | None = None      # None = unknown
    created: str = ""                   # YYYY-MM-DD
    expires: str = ""
    registrar: str = ""
    whois_error: str = ""
    whois_checked: str = ""
    # DNS part
    mx: list[str] = field(default_factory=list)
    spf: str = ""
    dmarc: str = ""
    dns_error: str = ""
    dns_checked: str = ""
    # set when a failed lookup was filled in from the saved copy
    saved_parts: list[str] = field(default_factory=list)

    def age_days(self, now: datetime | None = None) -> int | None:
        if not self.created:
            return None
        created = datetime.strptime(self.created, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        return max(0, ((now or datetime.now(timezone.utc)) - created).days)


def normalize(text: str) -> str:
    """Clean ASCII domain, or ValueError. The value comes from an untrusted email
    and is sent to a WHOIS server, so nothing but a plain domain may pass."""
    text = text.strip().lower().rstrip(".")
    try:
        text = text.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("This is not a valid domain name.") from None
    if not _DOMAIN_RE.fullmatch(text) or text.rsplit(".", 1)[1].isdigit():
        raise ValueError("This is not a valid domain name.")
    if text.rsplit(".", 1)[1] in RESERVED_TLDS:
        raise ValueError(f"'.{text.rsplit('.', 1)[1]}' is reserved for testing, so there is no real record to look up.")
    return text


# --- WHOIS ---
_CREATED = ("creation date", "created on", "created", "registered on", "registration time",
            "domain registration date", "registration date", "registered")
_EXPIRES = ("registry expiry date", "registrar registration expiration date", "expiry date",
            "expiration date", "expiration time", "expires on", "expires", "paid-till")
_NO_MATCH = re.compile(r"(?:no match\b|not found\b|no data found|no entries found|domain not found|"
                       r"no object found|status:\s*(?:free|available)|the queried object does not exist)", re.I)


def _whois_query(server: str, query: str) -> str:
    try:
        with socket.create_connection((server, 43), timeout=TIMEOUT) as s:
            s.sendall((query + "\r\n").encode("ascii"))
            data = b""
            while chunk := s.recv(4096):
                data += chunk
                if len(data) > 200_000:
                    break
    except OSError as e:
        raise LookupFailed(f"WHOIS server {server} did not answer") from e
    return data.decode("utf-8", errors="replace")


def _parse_date(text: str) -> str:
    text = text.strip()
    if m := re.match(r"(\d{4})[-./]?(\d{2})[-./]?(\d{2})", text):
        candidates = [("".join(m.groups()), "%Y%m%d")]
    else:
        first = text.split(" ")[0]
        candidates = [(first, "%d-%b-%Y"), (text[:11], "%d %b %Y")]
    for value, fmt in candidates:
        try:
            return datetime.strptime(value, fmt).strftime("%Y-%m-%d")
        except ValueError:
            pass
    return ""


def _whois_field(text: str, names: tuple[str, ...]) -> str:
    found = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep and value.strip():
            found.setdefault(key.strip().lower(), value.strip())
    return next((found[n] for n in names if n in found), "")


def _whois(domain: str) -> dict:
    tld = domain.rsplit(".", 1)[1]
    server = _whois_field(_whois_query("whois.iana.org", tld), ("refer", "whois"))
    if not re.fullmatch(r"[a-z0-9.-]+", server):
        raise LookupFailed(f"No WHOIS server for .{tld}")
    query = f"domain {domain}" if server.endswith("verisign-grs.com") else domain
    text = _whois_query(server, query)
    created = _parse_date(_whois_field(text, _CREATED))
    if created:
        return {"registered": True, "created": created,
                "expires": _parse_date(_whois_field(text, _EXPIRES)),
                "registrar": _whois_field(text, ("registrar", "sponsoring registrar"))}
    head = [ln.strip() for ln in text.splitlines() if ln.strip() and ln.strip()[0] not in "%#"][:5]
    if any(_NO_MATCH.search(ln) for ln in head):
        return {"registered": False}
    raise LookupFailed(f"WHOIS for .{tld} does not publish the registration date")


# --- RDAP: the HTTPS successor of WHOIS; used when port 43 is blocked or retired ---
def _rdap(domain: str) -> dict:
    req = urllib.request.Request(f"https://rdap.org/domain/{domain}",
                                 headers={"Accept": "application/rdap+json", "User-Agent": "phishing-analyzer"})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
            data = json.loads(r.read(1_000_000))
    except urllib.error.HTTPError as e:
        # rdap.org itself also answers 404 when it knows no server for the TLD
        if e.code == 404 and urlsplit(e.geturl() or "").hostname not in (None, "rdap.org", "www.rdap.org"):
            return {"registered": False}
        raise LookupFailed("No registration data for this domain") from e
    except (OSError, ValueError) as e:
        raise LookupFailed("No internet connection, or WHOIS is blocked on this network") from e
    events = {e.get("eventAction"): e.get("eventDate", "") for e in data.get("events", [])}
    registrar = ""
    for ent in data.get("entities", []):
        if "registrar" in ent.get("roles", []):
            for item in (ent.get("vcardArray") or [None, []])[1]:
                if item[0] == "fn":
                    registrar = str(item[3])
    return {"registered": True, "created": _parse_date(events.get("registration", "")),
            "expires": _parse_date(events.get("expiration", "")), "registrar": registrar}


def _registration(domain: str) -> dict:
    try:
        return _whois(domain)
    except LookupFailed:
        return _rdap(domain)


# --- DNS ---
def _records(name: str, rtype: str) -> list[str]:
    try:
        import dns.exception
        import dns.resolver
    except ImportError:
        raise LookupFailed("Install dnspython to check DNS records: pip install dnspython") from None
    try:
        answer = dns.resolver.resolve(name, rtype, lifetime=TIMEOUT)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.exception.DNSException, OSError) as e:
        raise LookupFailed("DNS did not answer. Check the internet connection") from e
    if rtype == "TXT":
        return [b"".join(r.strings).decode("utf-8", errors="replace") for r in answer]
    return [str(r.exchange).rstrip(".") for r in sorted(answer, key=lambda r: r.preference)]


def _dns(domain: str) -> dict:
    def policy(name: str, prefix: str) -> str:
        return next((t for t in _records(name, "TXT") if t.lower().startswith(prefix)), "")
    org = registrable_domain(domain)
    dmarc = policy(f"_dmarc.{domain}", "v=dmarc1")
    if not dmarc and org != domain:
        dmarc = policy(f"_dmarc.{org}", "v=dmarc1")   # subdomains inherit the policy
    return {"mx": [m for m in _records(domain, "MX") if m],   # "" = null MX: accepts no mail
            "spf": policy(domain, "v=spf1"), "dmarc": dmarc}


# --- saved results ---
def _load_cache() -> dict:
    try:
        data = json.loads(CACHE_PATH.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _saved(domain: str) -> DomainInfo | None:
    entry = _load_cache().get(domain)
    if not isinstance(entry, dict):
        return None
    known = {f.name for f in fields(DomainInfo)}
    try:
        info = DomainInfo(**{k: v for k, v in entry.items() if k in known})
        info.age_days()
        return info
    except (TypeError, ValueError):
        return None


_WHOIS_PART = ("registered", "created", "expires", "registrar", "whois_checked")
_DNS_PART = ("mx", "spf", "dmarc", "dns_checked")


def check_domain(text: str) -> DomainInfo:
    """Look the domain up. A part that gets no answer is filled from the saved copy."""
    domain = normalize(text)
    info = DomainInfo(domain)
    now = datetime.now(timezone.utc).isoformat(timespec="minutes")
    old = _saved(domain)

    with ThreadPoolExecutor(2) as pool:
        jobs = (("whois", _WHOIS_PART, pool.submit(_registration, registrable_domain(domain))),
                ("dns", _DNS_PART, pool.submit(_dns, domain)))
    for name, part, job in jobs:
        checked = f"{name}_checked"
        try:
            values = job.result() | {checked: now}
        except LookupFailed as e:
            if old and getattr(old, checked):
                values = {k: getattr(old, k) for k in part}
                info.saved_parts.append(name)
            else:
                values = {f"{name}_error": str(e)}
        for k, v in values.items():
            setattr(info, k, v)

    if info.whois_checked or info.dns_checked:
        entry = asdict(info)
        for k in ("saved_parts", "whois_error", "dns_error"):
            entry.pop(k)
        try:
            CACHE_PATH.write_text(json.dumps(_load_cache() | {domain: entry}, indent=2), encoding="utf-8")
        except OSError:
            pass  # saving is a convenience; the result is still shown
    return info


# --- scoring ---
def email_domains(p: ParsedEmail) -> list[str]:
    """Sender first, then Reply-To, then link domains."""
    out = [p.from_domain, p.reply_to_domain] + [u.domain for u in p.urls]
    return list(dict.fromkeys(d for d in out if d and "." in d and not d.rsplit(".", 1)[1].isdigit()))


def domain_hits(info: DomainInfo, is_sender: bool) -> list[RuleHit]:
    """Findings for a domain that appears in the email. Missing mail records only
    matter for the sender: a website used in a link does not need them."""
    d, hits, age = info.domain, [], info.age_days()
    if info.registered is False:
        hits.append(RuleHit("D002", "Domain is not registered", 30, f"WHOIS has no record for '{d}'"))
    elif age is not None and age < 30:
        hits.append(RuleHit("D001", "Domain was registered very recently", 30, f"'{d}' was created {info.created} ({age} days ago)"))
    elif age is not None and age < 180:
        hits.append(RuleHit("D001", "Domain was registered recently", 15, f"'{d}' was created {info.created} ({age} days ago)"))
    if is_sender and info.dns_checked:
        if not info.mx:
            hits.append(RuleHit("D003", "Sender domain cannot receive mail", 10, f"No MX record for '{d}'"))
        if not info.spf:
            hits.append(RuleHit("D004", "Sender domain has no SPF record", 10, f"No 'v=spf1' TXT record for '{d}'"))
        if not info.dmarc:
            hits.append(RuleHit("D005", "Sender domain has no DMARC policy", 5, f"No 'v=DMARC1' record at _dmarc.{d}"))
    return hits
