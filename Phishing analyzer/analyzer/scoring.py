# language: Python 3.10+, file: analyzer/scoring.py
# *score is an indicator, not proof of malicious intent*

from __future__ import annotations
from dataclasses import dataclass, field
from .rules import RuleHit

THRESHOLDS = [("LOW", 0), ("MEDIUM", 25), ("HIGH", 55), ("CRITICAL", 90)]


@dataclass
class AnalysisResult:
    parsed: object
    hits: list[RuleHit] = field(default_factory=list)
    total_points: int = 0
    risk_level: str = "LOW"
    disclaimer: str = (
        "This score is a heuristic indicator built from named rules. "
        "It is not proof of malicious intent and may produce false positives "
        "or miss sophisticated phishing. Always verify via an official channel."
    )


def risk_for(total: int) -> str:
    level = "LOW"
    for name, threshold in THRESHOLDS:
        if total >= threshold:
            level = name
    return level


def score(hits: list[RuleHit], parsed=None) -> AnalysisResult:
    total = sum(h.points for h in hits)
    return AnalysisResult(parsed=parsed, hits=hits, total_points=total,
                          risk_level=risk_for(total))