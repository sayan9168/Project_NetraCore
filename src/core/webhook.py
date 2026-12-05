"""
Advanced Signed Webhook Alerting (SOAR integration).
Delivers CRITICAL/HIGH findings to an external SOAR/XSOAR/Splunk SOAR
webhook with an HMAC-SHA256 signature so the receiver can authenticate
the payload — same zero-trust model as the evidence ledger.

Configuration (env):
  NETRA_WEBHOOK_URL      — target URL (feature disabled when unset)
  NETRA_WEBHOOK_SECRET   — shared HMAC secret (unsigned if unset)
  NETRA_WEBHOOK_TIMEOUT  — seconds (default 5)
"""
import hashlib
import hmac
import json
import logging
import os
import time
from typing import Dict, List

logger = logging.getLogger("netra.webhook")

try:
    import httpx
    HTTPX_AVAILABLE = True
except ImportError:  # pragma: no cover
    HTTPX_AVAILABLE = False


def _sign(body: bytes, secret: str) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


async def dispatch_critical_alerts(case_id: str, findings: List) -> Dict:
    """
    Fire-and-forget dispatch of CRITICAL/HIGH findings to the SOAR webhook.
    Never raises — alerting must not break the forensic pipeline.
    """
    url = os.getenv("NETRA_WEBHOOK_URL", "").strip()
    if not url:
        return {"dispatched": False, "reason": "webhook_disabled"}

    critical = [
        f for f in findings
        if str(getattr(f, "severity", "")).upper() in ("CRITICAL", "HIGH")
    ]
    if not critical:
        return {"dispatched": False, "reason": "no_critical_findings"}

    payload = {
        "event": "netracore.threat_batch",
        "source": "Project Netra-Core",
        "case_id": case_id,
        "dispatched_at": int(time.time()),
        "count": len(critical),
        "findings": [
            {
                "finding_id": str(getattr(f, "finding_id", "")),
                "module": str(getattr(f, "module", "")),
                "severity": str(getattr(f, "severity", "")),
                "title": str(getattr(f, "title", "")),
                "description": str(getattr(f, "description", "")),
                "confidence": float(getattr(f, "confidence", 0.0)),
            }
            for f in critical
        ],
    }

    body = json.dumps(payload, sort_keys=True, default=str).encode()
    headers = {"Content-Type": "application/json"}

    secret = os.getenv("NETRA_WEBHOOK_SECRET", "")
    if secret:
        headers["X-Netra-Signature"] = _sign(body, secret)
        headers["X-Netra-Timestamp"] = str(payload["dispatched_at"])

    if not HTTPX_AVAILABLE:
        logger.warning("httpx unavailable — webhook dispatch skipped")
        return {"dispatched": False, "reason": "httpx_unavailable"}

    timeout = float(os.getenv("NETRA_WEBHOOK_TIMEOUT", "5"))
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(url, content=body, headers=headers)
        ok = 200 <= resp.status_code < 300
        logger.info(
            "Webhook dispatch case=%s status=%s ok=%s", case_id, resp.status_code, ok
        )
        return {"dispatched": ok, "status_code": resp.status_code}
    except Exception as exc:  # pragma: no cover — network dependent
        logger.warning("Webhook dispatch failed for %s: %s", case_id, exc)
        return {"dispatched": False, "reason": str(exc)}
