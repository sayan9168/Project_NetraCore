"""
Advanced SIEM Export Engine.
Serializes sealed findings into:
  - CEF   (Common Event Format — Splunk, ArcSight, Microsoft Sentinel)
  - STIX  2.1 lite bundle (threat-intel platforms, MISP, OpenCTI)
  - JSON  (canonical forensic export)
"""
import json
import uuid
from datetime import datetime, timezone
from typing import Dict, List

PRODUCT = "Project Netra-Core"
VENDOR = "NetraCore"
VERSION = "6.2.0"

# CEF severity scale is 0-10
_SEV_TO_CEF = {"INFO": 1, "LOW": 3, "MEDIUM": 5, "HIGH": 7, "CRITICAL": 9}


def _escape_cef(value: str, is_extension: bool = False) -> str:
    text = str(value if value is not None else "")
    text = text.replace("\\", "\\\\").replace("\n", " ").replace("\r", " ")
    text = text.replace("|", "\\|")
    if is_extension:
        text = text.replace("=", "\\=")
    return text


def _parse_ts(value) -> datetime:
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        try:
            dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            dt = datetime.now(timezone.utc)
    else:
        dt = datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def to_cef(case_id: str, findings: List[Dict]) -> str:
    """Render findings as CEF:0 lines (one per finding)."""
    lines = []
    for f in findings:
        severity = str(f.get("severity", "INFO")).upper()
        cef_sev = _SEV_TO_CEF.get(severity, 1)
        module = _escape_cef(f.get("module", "UNKNOWN"))
        title = _escape_cef(f.get("title", "Netra finding"))
        ts = _parse_ts(f.get("timestamp"))
        rt_ms = int(ts.timestamp() * 1000)

        signature = f"NETRA-{module}-{severity}"
        name = title

        raw = f.get("raw_data", {}) if isinstance(f.get("raw_data"), dict) else {}
        extensions = [
            f"rt={rt_ms}",
            f"cs1={_escape_cef(f.get('description', ''), is_extension=True)}",
            "cs1Label=description",
            f"cs2={_escape_cef(json.dumps(raw, sort_keys=True, default=str), is_extension=True)}",
            "cs2Label=rawData",
            f"cn1={int(float(f.get('confidence', 0)) * 100)}",
            "cn1Label=confidencePercent",
            f"act={_escape_cef(case_id, is_extension=True)}",
            f"flexNumber1={cef_sev}",
            "flexNumber1Label=severityScore",
        ]
        lines.append(
            f"CEF:0|{_escape_cef(VENDOR)}|{_escape_cef(PRODUCT)}|{VERSION}|"
            f"{signature}|{name}|{cef_sev}|{' '.join(extensions)}"
        )
    return "\n".join(lines)


def to_stix(case_id: str, findings: List[Dict]) -> Dict:
    """Render findings as a STIX 2.1 bundle (identity + indicators + report)."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    identity_id = f"identity--{uuid.uuid5(uuid.NAMESPACE_URL, 'netra-core-forensic-engine')}"

    objects: List[Dict] = [{
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": now,
        "modified": now,
        "name": PRODUCT,
        "identity_class": "system",
        "description": "Government Cyber-Defense & Forensic Engine",
    }]

    for f in findings:
        finding_id = str(f.get("finding_id") or uuid.uuid4())
        title = str(f.get("title", "finding")).replace("\\", "\\\\").replace("'", "\\'")
        severity = str(f.get("severity", "INFO")).upper()
        pattern = f"[x-netra-finding:title = '{title}']"
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": f"indicator--{uuid.uuid5(uuid.NAMESPACE_DNS, finding_id)}",
            "created": now,
            "modified": now,
            "name": str(f.get("title", "Netra finding"))[:256],
            "description": str(f.get("description", "")),
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": _parse_ts(f.get("timestamp")).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "confidence": int(float(f.get("confidence", 0.5)) * 100),
            "labels": [severity, str(f.get("module", "UNKNOWN"))],
            "x_netra_severity": severity,
            "x_netra_module": str(f.get("module", "")),
        })

    objects.append({
        "type": "report",
        "spec_version": "2.1",
        "id": f"report--{uuid.uuid5(uuid.NAMESPACE_DNS, case_id)}",
        "created": now,
        "modified": now,
        "name": f"Netra-Core Forensic Report — {case_id}",
        "published": now,
        "object_refs": [o["id"] for o in objects if o["type"] != "report"],
    })

    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


def to_json(case_id: str, findings: List[Dict], chain_status: str = "UNKNOWN") -> Dict:
    """Canonical JSON export with chain-of-custody status."""
    return {
        "export_type": "netracore-forensic-export",
        "version": VERSION,
        "case_id": case_id,
        "chain_status": chain_status,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "findings_count": len(findings),
        "findings": findings,
    }


EXPORTERS = {"cef": to_cef, "stix": to_stix, "json": to_json}
