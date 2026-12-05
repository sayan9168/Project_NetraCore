"""
Advanced Platform Analytics.
Aggregates vault state into SOC-ready KPIs: severity distribution,
module workload, case lifecycle, and rolling risk trends.
"""
import json
from collections import Counter, defaultdict
from datetime import datetime
from typing import Dict, List

from src.core.risk import RiskEngine

_SEV_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def build_analytics(all_findings: List, cases: List[Dict] = None) -> Dict:
    """
    all_findings : list of (case_id, finding_dict)
    cases        : optional case registry rows from EvidenceVault.list_cases()
    """
    cases = cases or []
    by_severity: Counter = Counter()
    by_module: Counter = Counter()
    by_case: Dict[str, Counter] = defaultdict(Counter)
    confidences: List[float] = []
    timeline: Dict[str, int] = defaultdict(int)  # date -> findings

    for case_id, f in all_findings:
        if not isinstance(f, dict):
            continue
        sev = str(f.get("severity", "INFO")).upper()
        mod = str(f.get("module", "UNKNOWN"))
        by_severity[sev] += 1
        by_module[mod] += 1
        by_case[case_id][sev] += 1
        try:
            confidences.append(float(f.get("confidence", 0.0)))
        except (TypeError, ValueError):
            pass
        ts = str(f.get("timestamp", ""))[:10]
        if len(ts) == 10:
            timeline[ts] += 1

    # Per-case risk scores (top risk cases for the SOC wallboard)
    case_risk = []
    for cid, sev_counts in by_case.items():
        pseudo_findings = [
            {"severity": s, "confidence": 1.0, "module": "UNKNOWN"}
            for s, n in sev_counts.items()
            for _ in range(n)
        ]
        scored = RiskEngine.score(pseudo_findings)
        case_risk.append({
            "case_id": cid,
            "risk_score": scored["risk_score"],
            "risk_rating": scored["risk_rating"],
            "findings": sum(sev_counts.values()),
        })
    case_risk.sort(key=lambda c: -c["risk_score"])

    total = sum(by_severity.values())
    severity_pct = {
        s: round(100.0 * by_severity.get(s, 0) / total, 1) if total else 0.0
        for s in _SEV_ORDER
    }

    return {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "totals": {
            "cases": len(cases) or len(by_case),
            "findings": total,
            "critical_high": by_severity.get("CRITICAL", 0) + by_severity.get("HIGH", 0),
        },
        "severity_distribution": {s: by_severity.get(s, 0) for s in _SEV_ORDER},
        "severity_percent": severity_pct,
        "module_workload": dict(by_module.most_common()),
        "avg_confidence": round(sum(confidences) / len(confidences), 3) if confidences else 0.0,
        "findings_by_date": dict(sorted(timeline.items())),
        "top_risk_cases": case_risk[:10],
        "case_registry": cases,
        "health": {
            "chain_integrity": "verified_on_demand",   # /v1/evidence/verify/{id}
            "ledger": "HMAC-SHA256",
            "detection_rate": severity_pct["CRITICAL"] + severity_pct["HIGH"],
        },
    }
