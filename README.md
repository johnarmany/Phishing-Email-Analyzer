# Phishing Email Analyzer

<p align="center">
  <strong>A beginner-friendly desktop tool for reviewing suspicious emails.</strong><br>
  See the signals, understand the evidence, and make a more informed decision.
</p>

<p align="center">
  <a href="https://github.com/johnarmany/Phishing-Email-Analyzer/tree/main/Phishing%20analyzer"><img alt="Open the application folder" src="https://img.shields.io/badge/Open-Application%20Folder-2ea44f?style=for-the-badge"></a>
  <a href="https://github.com/johnarmany/Phishing-Email-Analyzer/blob/main/Phishing%20analyzer/README.md"><img alt="Read the full guide" src="https://img.shields.io/badge/Read-Full%20Guide-0969da?style=for-the-badge"></a>
  <a href="https://github.com/johnarmany/Phishing-Email-Analyzer/issues/new"><img alt="Get help or report a problem" src="https://img.shields.io/badge/Need%20Help%3F-Open%20an%20Issue-d73a4a?style=for-the-badge"></a>
</p>

## Start here

The application and its detailed guide are inside **[Phishing analyzer](Phishing%20analyzer/)**.

1. Download or clone this repository.
2. Open the `Phishing analyzer` folder in a terminal.
3. Follow the [full setup and usage guide](Phishing%20analyzer/README.md).

If you already have Python 3.10 or newer installed, the commands to run from inside that folder are:

```bash
python -m venv .venv
```

Activate the environment:

- **Windows PowerShell:** `.\.venv\Scripts\Activate.ps1`
- **macOS/Linux:** `source .venv/bin/activate`

Then install and start the app:

```bash
pip install -r requirements.txt
python main.py
```

## What’s included

- A desktop interface for opening `.eml` files or pasting raw email.
- Explainable findings about senders, authentication, message content, and links.
- Optional, user-started domain registration and DNS checks.
- Sample emails, report exports, and local analysis history.

Email analysis is static: the app does not open links, open attachments, or execute email content. Scores are clues for review, not proof that an email is safe or malicious.

## Repository map

```text
Phishing-Email-Analyzer/
└── Phishing analyzer/
    ├── analyzer/       Analysis and report logic
    ├── gui/            Desktop interface
    ├── samples/        Example email files
    ├── tests/          Automated tests
    ├── main.py         App entry point
    ├── requirements.txt
    └── README.md       Full guide
```

For setup details, features, limitations, and tests, continue to the [full guide](Phishing%20analyzer/README.md).
