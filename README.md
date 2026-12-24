# Phishing Email Analyzer

<p align="center">
  <strong>Understand suspicious emails with clear, explainable evidence.</strong><br>
  A desktop app for inspecting email headers, links, authentication results, and risk signals.
</p>

<p align="center">
  <a href="https://github.com/johnarmany/Phishing-Email-Analyzer"><img alt="View on GitHub" src="https://img.shields.io/badge/View-GitHub-181717?style=for-the-badge&logo=github"></a>
  <a href="https://github.com/johnarmany/Phishing-Email-Analyzer/issues/new"><img alt="Report an issue" src="https://img.shields.io/badge/Report-Issue-d73a4a?style=for-the-badge"></a>
</p>

<p align="center">
  <img alt="Python 3.10+" src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white">
  <img alt="PySide6 desktop app" src="https://img.shields.io/badge/UI-PySide6-41CD52">
  <img alt="Explainable analysis" src="https://img.shields.io/badge/Analysis-Explainable-6f42c1">
</p>

## What it does

Analyze raw email or `.eml` files with static, explainable rules. Review sender details, SPF/DKIM/DMARC results, links, findings, and recommended next steps. Save local history and export reports as HTML, text, or JSON.

**Safety:** links are not opened or fetched, attachments are not opened, and email content is not executed. The optional domain check runs only when you choose it and contacts registration and DNS services.

## Get started

You are already at the project folder. With Python 3.10 or newer installed, open a terminal in this repository and run:

**Windows PowerShell:**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python main.py
```

**macOS / Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python main.py
```

To use the app, open an `.eml` file or paste the complete email (including headers), then choose **Analyze email**. The included **Samples** button loads example messages.

## Project folders

```text
Phishing-Email-Analyzer/
├── analyzer/       Email parsing, analysis rules, scoring, and reports
├── gui/            Desktop interface
├── samples/        Example .eml files
├── tests/          Automated tests
├── main.py         App entry point
├── requirements.txt
└── README.md       This guide
```

Run the tests with `pytest -q`.

A risk score is a clue for review, not proof that a message is malicious or safe. See the code and limitations in the folders above; verify important requests through a trusted channel.
