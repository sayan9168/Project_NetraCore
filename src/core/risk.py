"""
Advanced Case Risk Scoring Engine.
Aggregates per-finding severity + confidence into a 0-100 case risk score
with a qualitative rating and per-module breakdown.
"""
import json
from collections import Counter, defaultdict
from typing import Dict, List

SEVERITY_WEIGHTS = {
    "CRITICAL": 40.0,
    "HIGH": 25.0,
    "MEDIUM": 12.0,
    "LOW": 5.0,
    "INFO": 1.0,
}

RATING_BANDS = (
    (75, "CRITICAL"),
    (50, "HIGH"),
    (25, "MODERATE"),
    (0, "LOW"),
)


class RiskEngine:
    """Deterministic, explainable risk scorer (no ML required)."""

    @staticmethod
    def score(findings: List[Dict]) -> Dict:
        """
        Score a list of finding dicts (as stored in the vault).
        Formula: sum(weight(severity) * confidence), capped at 100.
        """
        raw = 0.0
        by_severity = Counter()
        by_module = defaultdict(lambda: {"count": 0, "weighted": 0.0})
        contributors = []

        for f in findings:
            severity = str(f.get("severity", "INFO")).upper()
            confidence = float(f.get("confidence", 0.5) or 0.0)
            confidence = max(0.0, min(1.0, confidence))
            weight = SEVERITY_WEIGHTS.get(severity, 1.0)
            contribution = weight * confidence

            raw += contribution
            by_severity[severity] += 1
            module = str(f.get("module", "UNKNOWN"))
            by_module[module]["count"] += 1
            by_module[module]["weighted"] += contribution
            contributors.append({
                "finding_id": f.get("finding_id"),
                "title": f.get("title"),
                "severity": severity,
                "contribution": round(contribution, 2),
            })

        score = round(min(100.0, raw), 1)
        rating = "LOW"
        for threshold, label in RATING_BANDS:
            if score >= threshold:
                rating = label
                break

        # Top drivers of the score (for the analyst UI)
        contributors.sort(key=lambda c: c["contribution"], reverse=True)

        return {
            "risk_score": score,
            "risk_rating": rating,
            "findings_total": len(findings),
            "by_severity": dict(by_severity),
            "by_module": {
                m: {"count": v["count"], "weighted": round(v["weighted"], 2)}
                for m, v in by_module.items()
            },
            "top_contributors": contributors[:5],
            "formula": "sum(SEVERITY_WEIGHT[sev] * confidence), capped at 100",
        }

    @staticmethod
    def score_from_raw(raw_findings: List[str]) -> Dict:
        parsed = []
        for raw in raw_findings:
            try:
                parsed.append(json.loads(raw))
            except (json.JSONDecodeError, TypeError):
                continue
        return RiskEngine.score(parsed)
