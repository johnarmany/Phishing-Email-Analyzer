# language: Python 3.10+, file: analyzer/export.py
# *single-report exporters: JSON, TXT, HTML*

from __future__ import annotations
import json
from html import escape
from .scoring import AnalysisResult


def to_json(result: AnalysisResult, indent: int = 2) -> str:
    return json.dumps({
        "subject": getattr(result.parsed, "subject", ""),
        "from": getattr(result.parsed, "from_header", ""),
        "risk_level": result.risk_level,
        "total_points": result.total_points,
        "disclaimer": result.disclaimer,
        "rules": [
            {
                "rule_id": h.rule_id,
                "description": h.description,
                "points": h.points,
                "evidence": h.evidence,
            }
            for h in result.hits
        ],
        "recommended_actions": actions_for(result.risk_level),
    }, indent=indent, ensure_ascii=False)


RECOMMENDED_ACTIONS = [
    "Do not click links or open attachments in the message.",
    "Do not reply or provide credentials, payment details, or personal data.",
    "Verify the message via an official channel you locate yourself (company site, phone number on your card).",
    "Report the message to your IT/security team (or the impersonated brand's phishing address).",
    "If credentials were already entered, change the password and enable MFA immediately.",
]


LOW_RISK_ACTIONS = [
    "No strong phishing signs were found, but a low score does not prove the message is safe.",
    "Check that you know the sender and were expecting this message.",
    "If it asks for money, passwords, or personal data, verify through an official channel first.",
]


def actions_for(risk_level: str) -> list[str]:
    return LOW_RISK_ACTIONS if risk_level == "LOW" else RECOMMENDED_ACTIONS


def to_text(result: AnalysisResult) -> str:
    lines = [
        "Phishing Analysis Report",
        "=" * 24,
        f"Subject: {getattr(result.parsed, 'subject', '')}",
        f"From:    {getattr(result.parsed, 'from_header', '')}",
        f"Risk:    {result.risk_level}  ({result.total_points} points)",
        "",
        "Triggered rules:",
    ]
    if not result.hits:
        lines.append("  (none)")
    for h in result.hits:
        lines.append(f"  [{h.rule_id}] +{h.points}  {h.description}")
        lines.append(f"           evidence: {h.evidence}")
    lines += ["", "Recommended actions:"]
    lines += [f"  - {a}" for a in actions_for(result.risk_level)]
    lines += ["", result.disclaimer]
    return "\n".join(lines)


def to_html(result: AnalysisResult) -> str:
    rows = "".join(
        f"<tr><td>{escape(h.rule_id)}</td><td>+{h.points}</td>"
        f"<td>{escape(h.description)}</td><td>{escape(h.evidence)}</td></tr>"
        for h in result.hits
    ) or '<tr><td colspan="4">No rules triggered.</td></tr>'
    actions = "".join(f"<li>{escape(a)}</li>" for a in actions_for(result.risk_level))
    return f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Phishing Analysis Report</title>
<style>
body{{font-family:sans-serif;max-width:900px;margin:2em auto;color:#111}}
table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #ccc;padding:6px;text-align:left;vertical-align:top}}
.risk{{font-weight:bold;padding:4px 10px;border-radius:4px;display:inline-block}}
.LOW{{background:#d8f5d8}} .MEDIUM{{background:#fff3b0}}
.HIGH{{background:#ffd0a8}} .CRITICAL{{background:#ffb0b0}}
.disclaimer{{font-size:0.9em;color:#444;margin-top:1em}}
</style></head><body>
<h1>Phishing Analysis Report</h1>
<p><strong>Subject:</strong> {escape(getattr(result.parsed, 'subject', ''))}<br>
<strong>From:</strong> {escape(getattr(result.parsed, 'from_header', ''))}<br>
<strong>Risk:</strong> <span class="risk {result.risk_level}">{result.risk_level}</span>
({result.total_points} points)</p>
<h2>Triggered rules</h2>
<table><thead><tr><th>Rule</th><th>Points</th><th>Description</th><th>Evidence</th></tr></thead>
<tbody>{rows}</tbody></table>
<h2>Recommended actions</h2>
<ul>{actions}</ul>
<p class="disclaimer">{escape(result.disclaimer)}</p>
</body></html>"""