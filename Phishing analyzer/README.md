# Phishing Email Detection & Analyzer

Static, explainable analysis of suspicious emails. No links are fetched,
no attachments are opened, no content is executed. Every risk decision
comes from a named rule with a points value and visible evidence.

## Setup

    python -m venv .venv
    . .venv/bin/activate        # or .venv\Scripts\activate on Windows
    pip install -r requirements.txt

## Run

    python main.py

Drop an `.eml` file on the window, click **Open .eml** (Ctrl+O), or paste the
raw email with its full headers and click **Analyze email** (Ctrl+Enter).
**Samples** loads the two synthetic examples.

- **Overview**: sender fields, SPF / DKIM / DMARC, and the main reasons
- **Findings**: every triggered rule with points and evidence
- **Links**: where each link goes, how it was shown, and its warnings
- **Domain**: optional online check of the sender or any other domain (see below)
- **What to do**: recommended actions for the risk level
- **History**: results saved to `history.json` in the current folder

Export the report as HTML, text, or JSON. Switch between dark and light at the
top right.

## Check domain (optional, needs internet)

Everything else works offline. **Check domain** performs the passive recon from
the "Phishing Investigation" scenario on one domain:

- WHOIS (RDAP over HTTPS when port 43 is blocked): registration date, registrar
- DNS: MX, SPF, and DMARC records

A very new domain, an unregistered one, or missing mail records add points
(rules D001 to D005). Only registries and the DNS resolver are asked; the site
itself is never opened. Results are saved to `domain_cache.json` and shown with
their date when there is no connection.

## Run tests

    pytest -q

## Project layout

    analyzer/parser.py    email.parser + URL decomposition
    analyzer/rules.py     data-driven rule table (add a Rule to extend)
    analyzer/scoring.py   points → risk level + disclaimer
    analyzer/history.py   append-only JSON history
    analyzer/domain_check.py  optional WHOIS / DNS lookup
    analyzer/export.py    JSON / TXT / HTML report writers
    gui/main_window.py    PySide6 window
    gui/widgets.py        risk meter, finding cards, drop-enabled editor
    gui/theme.py          dark / light colors and stylesheet
    samples/              synthetic benign + phishing .eml files
    tests/                pytest coverage of parse, rules, scoring, export, GUI

## Safety

- Email analysis is static only. URLs and attachments are never fetched, rendered,
  or executed.
- The only network access is the **Check domain** button. It tells the registry
  and DNS servers which domain you looked up, and it never runs by itself.
- The risk score is an indicator, not proof of malicious intent. Rule-based
  systems produce both false positives and false negatives.

## Limitations

- Keyword rules are English only; Arabic phishing text is read correctly but its
  wording is not scored.
- `BRAND_DOMAINS` in `analyzer/rules.py` is a short list. A real regional domain
  that is missing from it will be flagged; add it there.
- False positives: legitimate brands sometimes use mismatched display names,
  Reply-To addresses, or shorteners (marketing senders). Rule hits must be
  reviewed in context.
- False negatives: sophisticated phishing can pass every rule — good grammar,
  no urgency, correctly signed mail, clean URL on a compromised legitimate
  domain. Authentication passes are strong but not conclusive.
- A score is never proof. Use it to prioritize a human decision, not replace one.