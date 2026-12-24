# language: Python 3.10+, file: analyzer/history.py
# *local JSON history — one file, append-only list*

from __future__ import annotations
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from .scoring import AnalysisResult

DEFAULT_PATH = Path(os.environ.get("PHISH_ANALYZER_HISTORY", "history.json"))


def _result_to_dict(result: AnalysisResult) -> dict:
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "subject": getattr(result.parsed, "subject", ""),
        "from": getattr(result.parsed, "from_header", ""),
        "risk_level": result.risk_level,
        "total_points": result.total_points,
        "hits": [
            {
                "rule_id": h.rule_id,
                "description": h.description,
                "points": h.points,
                "evidence": h.evidence,
            }
            for h in result.hits
        ],
    }


def save(result: AnalysisResult, path: Path | None = None) -> Path:
    p = path or DEFAULT_PATH
    data = load(p)
    if not data and p.exists() and p.read_text(encoding="utf-8", errors="replace").strip() not in ("", "[]"):
        # unreadable file: keep a copy instead of silently overwriting it
        p.replace(p.with_name(p.name + ".bak"))
    data.append(_result_to_dict(result))
    p.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    return p


def load(path: Path | None = None) -> list[dict]:
    p = path or DEFAULT_PATH
    if not p.exists():
        return []
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [d for d in data if isinstance(d, dict)] if isinstance(data, list) else []
