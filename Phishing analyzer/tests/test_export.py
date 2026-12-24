# language: Python 3.10+, file: tests/test_export.py
import json
from pathlib import Path
from analyzer.parser import parse_email
from analyzer.rules import evaluate
from analyzer.scoring import score
from analyzer import export, history

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def _analyze(name: str):
    p = parse_email((SAMPLES / name).read_text(encoding="utf-8"))
    return score(evaluate(p), parsed=p)


def test_export_json_roundtrip():
    r = _analyze("phishing_sample.eml")
    blob = json.loads(export.to_json(r))
    assert blob["risk_level"] in ("HIGH", "CRITICAL")
    assert blob["total_points"] >= 55
    assert isinstance(blob["rules"], list) and blob["rules"]
    assert all("rule_id" in x and "evidence" in x for x in blob["rules"])
    assert blob["recommended_actions"]


def test_export_text_contains_sections():
    r = _analyze("phishing_sample.eml")
    txt = export.to_text(r)
    assert "Phishing Analysis Report" in txt
    assert "Triggered rules:" in txt
    assert "Recommended actions:" in txt
    assert "not proof" in txt.lower()


def test_export_html_contains_rules_and_risk():
    r = _analyze("phishing_sample.eml")
    html = export.to_html(r)
    assert "<html" in html.lower()
    assert r.risk_level in html
    for h in r.hits:
        assert h.rule_id in html


def test_history_append_and_load(tmp_path):
    path = tmp_path / "history.json"
    r1 = _analyze("benign_newsletter.eml")
    r2 = _analyze("phishing_sample.eml")
    history.save(r1, path=path)
    history.save(r2, path=path)
    data = history.load(path=path)
    assert len(data) == 2
    assert data[0]["risk_level"] in ("LOW", "MEDIUM")
    assert data[1]["risk_level"] in ("HIGH", "CRITICAL")
    assert "timestamp" in data[0]