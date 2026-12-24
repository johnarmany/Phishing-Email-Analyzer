# language: Python 3.10+, file: analyzer/__init__.py
from .parser import parse_email, ParsedEmail, ParsedURL
from .rules import evaluate, RuleHit, RULES
from .scoring import score, AnalysisResult, risk_for
from . import history, export

__all__ = [
    "parse_email", "ParsedEmail", "ParsedURL",
    "evaluate", "RuleHit", "RULES",
    "score", "AnalysisResult", "risk_for",
    "history", "export",
]