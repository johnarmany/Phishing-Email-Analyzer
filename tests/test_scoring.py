# language: Python 3.10+, file: tests/test_scoring.py
from pathlib import Path
from analyzer.parser import parse_email
from analyzer.rules import evaluate, RuleHit
from analyzer.scoring import score, risk_for

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_risk_thresholds():
    assert risk_for(0) == "LOW"
    assert risk_for(24) == "LOW"
    assert risk_for(25) == "MEDIUM"
    assert risk_for(54) == "MEDIUM"
    assert risk_for(55) == "HIGH"
    assert risk_for(89) == "HIGH"
    assert risk_for(90) == "CRITICAL"


def test_score_sums_points():
    hits = [
        RuleHit("R001", "x", 15, "e"),
        RuleHit("R011", "y", 25, "e"),
    ]
    r = score(hits)
    assert r.total_points == 40
    assert r.risk_level == "MEDIUM"
    assert len(r.hits) == 2
    assert r.disclaimer


def test_benign_sample_low_risk():
    p = parse_email((SAMPLES / "benign_newsletter.eml").read_text(encoding="utf-8"))
    r = score(evaluate(p), parsed=p)
    assert r.risk_level in ("LOW", "MEDIUM")
    assert r.total_points < 55


def test_phishing_sample_high_or_critical():
    p = parse_email((SAMPLES / "phishing_sample.eml").read_text(encoding="utf-8"))
    r = score(evaluate(p), parsed=p)
    assert r.risk_level in ("HIGH", "CRITICAL")
    assert r.total_points >= 55
    # every hit is attributable to a named rule
    for h in r.hits:
        assert h.rule_id.startswith("R")
        assert h.points > 0
        assert h.evidence