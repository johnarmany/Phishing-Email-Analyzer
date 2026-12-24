# Phishing Email Analyzer

<p align="center">
  <strong>Understand suspicious emails with clear, explainable evidence.</strong><br>
  A desktop tool for inspecting email headers, links, authentication results, and risk signals.
</p>

<p align="center">
  <a href="https://github.com/johnarmany/Phishing-Email-Analyzer/tree/main/Phishing%20analyzer"><img alt="Open project" src="https://img.shields.io/badge/Explore-Project-2ea44f?style=for-the-badge"></a>
  <a href="https://github.com/johnarmany/Phishing-Email-Analyzer"><img alt="View on GitHub" src="https://img.shields.io/badge/View-GitHub-181717?style=for-the-badge&logo=github"></a>
  <a href="https://github.com/johnarmany/Phishing-Email-Analyzer/issues/new"><img alt="Report an issue" src="https://img.shields.io/badge/Report-Issue-d73a4a?style=for-the-badge"></a>
</p>

<p align="center">
  <img alt="Python 3.10+" src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="PySide6 desktop app" src="https://img.shields.io/badge/UI-PySide6-41CD52">
  <img alt="Explainable analysis" src="https://img.shields.io/badge/Analysis-Explainable-6f42c1">
</p>

---

## What it does

Phishing Email Analyzer performs **static, rule-based analysis** of raw email or `.eml` files. It highlights signals that may deserve attention and shows the rule and evidence behind each finding.

- Inspect sender details and SPF, DKIM, and DMARC results.
- Review triggered rules, point values, and supporting evidence.
- See where links point and how they were presented in the message.
- Get practical next-step guidance based on the overall risk level.
- Keep a local analysis history and export reports as HTML, text, or JSON.
- Optionally check a domain's registration and mail DNS records.

> **Safety by design:** email links are not opened or fetched, attachments are not opened, and email content is not executed. The optional domain check only contacts domain registration and DNS services, and runs only when you choose it.

## Get started

The app lives in the `Phishing analyzer/` directory. Open a terminal there, then run:

### 1. Create and activate a virtual environment

**Windows (PowerShell):**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**macOS / Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 2. Install dependencies and launch

```bash
pip install -r requirements.txt
python main.py
```

Python 3.10 or newer is required. PySide6 provides the desktop interface. The optional domain lookup uses dnspython.

## Use the app

1. Drop an `.eml` file into the window, choose **Open .eml**, or paste a complete raw email including its headers.
2. Choose **Analyze email** to review the result.
3. Explore the **Overview**, **Findings**, **Links**, **Domain**, **What to do**, and **History** tabs.
4. Use the export controls to save a report as HTML, text, or JSON.

Keyboard shortcuts: **Ctrl+O** opens an email file; **Ctrl+Enter** analyzes pasted email. **Samples** loads included example messages. Dark and light themes are available.

## Optional domain check

The **Check domain** action performs a passive lookup for a domain you choose:

- Registration information through WHOIS or RDAP
- DNS mail exchanger (MX), SPF, and DMARC records

The app does not visit the domain's website. The lookup contacts registration and DNS services, so those services can see the domain being queried. Results are cached in `domain_cache.json`; cached results can be shown when offline. Email analysis itself works without an internet connection.

## Project structure

```text
Phishing analyzer/
├── analyzer/       Parsing, rules, scoring, history, domain checks, and exports
├── gui/            PySide6 desktop interface and themes
├── samples/        Example .eml messages for exploration
├── tests/          Automated test suite
├── main.py         Application entry point
└── requirements.txt
```

The rule catalog is in `analyzer/rules.py`. Findings are intended to be reviewable: each triggered rule includes its points and evidence.

## Tests

From the `Phishing analyzer/` directory, install the dependencies, then run:

```bash
pytest -q
```

## Understand the result

A risk score helps prioritize review; it is **not proof** that a message is malicious or safe. Rule-based analysis can produce false positives and false negatives. Check the evidence, verify important requests through a trusted channel, and follow your organization's security process.

Known limitations include English-only keyword rules and a short brand-domain list. Legitimate marketing email can trigger mismatch or shortener rules, while carefully crafted phishing may avoid the current checks. SPF, DKIM, and DMARC passing are useful signals, but do not by themselves prove a message is trustworthy.

## Contributing

Issues and pull requests are welcome. If you report a possible bug, include the steps to reproduce it and remove any personal or sensitive email data from examples.

<p align="center">
  <a href="https://github.com/johnarmany/Phishing-Email-Analyzer/issues">💬 Ask a question or share feedback</a>
  &nbsp;•&nbsp;
  <a href="https://github.com/johnarmany/Phishing-Email-Analyzer">⭐ Explore the repository</a>
</p>
