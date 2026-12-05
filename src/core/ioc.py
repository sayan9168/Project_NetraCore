"""
Advanced IOC (Indicator of Compression) Extraction & Cross-Case Correlation.
Extracts network/host indicators from sealed findings and correlates them
across every case in the vault to expose multi-case attack campaigns.
"""
import json
import re
from typing import Dict, Iterable, List, Set

# ── Indicator patterns ──────────────────────────────────────────────────────
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL = re.compile(r"\bhttps?://[^\s'\"<>]+", re.I)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)
_SHA256 = re.compile(r"\b[a-f0-9]{64}\b", re.I)
_MD5 = re.compile(r"\b[a-f0-9]{32}\b", re.I)
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)

IOC_TYPES = ("ipv4", "url", "email", "sha256", "md5", "cve", "domain")

# Severity assigned when an indicator recurs across multiple cases
MULTI_CASE_SEVERITY = "HIGH"


def extract_iocs(text: str) -> Dict[str, Set[str]]:
    """Extract all IOC types from a text blob."""
    if not text:
        return {t: set() for t in IOC_TYPES}

    text = str(text)
    emails = {m.group(0).lower() for m in _EMAIL.finditer(text)}

    domains = set()
    for m in _DOMAIN.finditer(text):
        d = m.group(0).lower()
        # Skip the domain part of an email (already captured as email IOC)
        if any(e.endswith("@" + d) for e in emails):
            continue
        # Skip obvious file names (e.g. report.pdf, evidence_test.jpg)
        if "." in d and d.rsplit(".", 1)[1].isdigit():
            continue
        domains.add(d)

    return {
        "ipv4": {m.group(0) for m in _IPV4.finditer(text)},
        "url": {m.group(0) for m in _URL.finditer(text)},
        "email": emails,
        "sha256": {m.group(0).lower() for m in _SHA256.finditer(text)},
        "md5": {m.group(0).lower() for m in _MD5.finditer(text)},
        "cve": {m.group(0).upper() for m in _CVE.finditer(text)},
        "domain": domains,
    }


def _finding_text(finding: Dict) -> str:
    """Flatten a finding dict into searchable text."""
    parts = [
        str(finding.get("title", "")),
        str(finding.get("description", "")),
        json.dumps(finding.get("raw_data", {}), sort_keys=True, default=str),
    ]
    return " ".join(parts)


def build_ioc_index(findings_with_cases: Iterable) -> Dict[str, Dict]:
    """
    Build a global IOC index.
    Input : iterable of (case_id, finding_dict)
    Output: {indicator: {"type": ..., "cases": [...], "case_count": n, "correlated": bool}}
    """
    index: Dict[str, Dict] = {}
    for case_id, finding in findings_with_cases:
        if not case_id or not isinstance(finding, dict):
            continue
        for ioc_type, values in extract_iocs(_finding_text(finding)).items():
            for value in values:
                entry = index.setdefault(
                    value, {"type": ioc_type, "cases": [], "_case_set": set()}
                )
                if case_id not in entry["_case_set"]:
                    entry["_case_set"].add(case_id)
                    entry["cases"].append(case_id)

    result = {}
    for value, entry in index.items():
        case_count = len(entry["_case_set"])
        result[value] = {
            "indicator": value,
            "type": entry["type"],
            "cases": entry["cases"],
            "case_count": case_count,
            "correlated": case_count > 1,
        }
    return result


def correlate(index: Dict[str, Dict], min_cases: int = 2) -> List[Dict]:
    """Return indicators seen in >= min_cases cases, sorted by spread."""
    hits = [e for e in index.values() if e["case_count"] >= min_cases]
    hits.sort(key=lambda e: (-e["case_count"], e["indicator"]))
    return hits


def find_indicator(index: Dict[str, Dict], indicator: str) -> Dict:
    """Lookup a single indicator (case-insensitive)."""
    if indicator in index:
        return index[indicator]
    lowered = indicator.lower()
    for key, entry in index.items():
        if key.lower() == lowered:
            return entry
    return {}
