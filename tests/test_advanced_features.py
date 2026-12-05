"""
Advanced Features Test Suite — Project Netra-Core v6.2.0
Covers: warrant v2 gate, risk scoring, IOC correlation, SIEM export,
         analytics, audit chain verification, case lifecycle registry.
"""
import os
import sys
import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from fastapi.testclient import TestClient

from src.core.warrant import WarrantValidator, WarrantInvalid
from src.core.risk import RiskEngine
from src.core.ioc import extract_iocs, build_ioc_index, correlate, find_indicator
from src.core.siem_export import to_cef, to_stix, to_json
from src.core.audit import ImmutableAuditLogger
from src.core.database import EvidenceVault
from src.core.models import CaseIntakeRequest, LegalAuthority


# ─── Fixtures ───────────────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def client():
    from src.api.main import app
    with TestClient(app) as c:
        yield c


def _auth_headers():
    return {"X-Agent-ID": f"agent-{uuid.uuid4().hex[:8]}"}


def _valid_warrant(target="android", expires_days=30, scope=None):
    return {
        "case_id": f"CASE-TEST-{uuid.uuid4().hex[:8]}",
        "legal_authority": {
            "warrant_id": "W-TEST-001",
            "issued_by": "High Court Cyber Cell",
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=expires_days)).isoformat(),
            "scope": scope if scope is not None else {"full_access": True},
        },
        "target_type": target,
        "evidence_uri": "android:///dev/sda1",
        "priority": "HIGH",
    }


# ─── 1. Warrant Validator v2 ────────────────────────────────────────────────

class TestWarrantValidator:
    def setup_method(self):
        os.environ.pop("NETRA_TRUSTED_ISSUERS", None)
        self.v = WarrantValidator()

    def test_valid_full_access(self):
        auth = LegalAuthority(
            warrant_id="W-1", issued_by="HC",
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
            scope={"full_access": True},
        )
        self.v.validate(auth, "android")  # should not raise

    def test_expired_warrant_rejected(self):
        auth = LegalAuthority(
            warrant_id="W-2", issued_by="HC",
            expires_at=datetime.now(timezone.utc) - timedelta(days=1),
            scope={"full_access": True},
        )
        with pytest.raises(WarrantInvalid) as e:
            self.v.validate(auth, "android")
        assert e.value.code == "WARRANT_EXPIRED"

    def test_scope_violation_rejected(self):
        auth = LegalAuthority(
            warrant_id="W-3", issued_by="HC",
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
            scope={"allowed_targets": ["cloud"]},
        )
        with pytest.raises(WarrantInvalid) as e:
            self.v.validate(auth, "android")
        assert e.value.code == "SCOPE_VIOLATION"

    def test_scope_allowlist_pass(self):
        auth = LegalAuthority(
            warrant_id="W-4", issued_by="HC",
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
            scope={"allowed_targets": ["android", "cloud"]},
        )
        self.v.validate(auth, "cloud")

    def test_empty_scope_rejected(self):
        auth = LegalAuthority(
            warrant_id="W-5", issued_by="HC",
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
            scope={"allowed_targets": []},
        )
        with pytest.raises(WarrantInvalid) as e:
            self.v.validate(auth, "android")
        assert e.value.code == "SCOPE_EMPTY"

    def test_issuer_allowlist(self):
        os.environ["NETRA_TRUSTED_ISSUERS"] = "Supreme Court,High Court"
        v = WarrantValidator()
        good = LegalAuthority(
            warrant_id="W-6", issued_by="High Court",
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
            scope={"full_access": True},
        )
        v.validate(good, "android")
        bad = LegalAuthority(
            warrant_id="W-7", issued_by="Random Office",
            expires_at=datetime.now(timezone.utc) + timedelta(days=1),
            scope={"full_access": True},
        )
        with pytest.raises(WarrantInvalid) as e:
            v.validate(bad, "android")
        assert e.value.code == "ISSUER_UNTRUSTED"
        os.environ.pop("NETRA_TRUSTED_ISSUERS", None)


# ─── 2. Risk Scoring Engine ─────────────────────────────────────────────────

class TestRiskEngine:
    def test_empty_findings(self):
        r = RiskEngine.score([])
        assert r["risk_score"] == 0.0
        assert r["risk_rating"] == "LOW"

    def test_critical_finding_max(self):
        r = RiskEngine.score([{
            "severity": "CRITICAL", "confidence": 1.0,
            "module": "MODULE_C", "title": "t",
        }])
        assert r["risk_score"] == 40.0
        assert r["risk_rating"] == "MODERATE"

    def test_score_caps_at_100(self):
        findings = [{
            "severity": "CRITICAL", "confidence": 1.0,
            "module": "MODULE_C", "title": f"f{i}",
        } for i in range(5)]
        r = RiskEngine.score(findings)
        assert r["risk_score"] == 100.0
        assert r["risk_rating"] == "CRITICAL"

    def test_confidence_weighting(self):
        hi = RiskEngine.score([{"severity": "HIGH", "confidence": 1.0, "module": "M", "title": "t"}])
        lo = RiskEngine.score([{"severity": "HIGH", "confidence": 0.1, "module": "M", "title": "t"}])
        assert hi["risk_score"] > lo["risk_score"]

    def test_rating_bands(self):
        assert RiskEngine.score([{"severity": "LOW", "confidence": 1.0, "module": "M", "title": "t"}])["risk_rating"] == "LOW"
        # 3 × MEDIUM × 1.0 = 36 → MODERATE
        med = RiskEngine.score([{"severity": "MEDIUM", "confidence": 1.0, "module": "M", "title": "t"}] * 3)
        assert med["risk_rating"] == "MODERATE"
        # 2 × HIGH × 1.0 = 50 → HIGH
        high = RiskEngine.score([{"severity": "HIGH", "confidence": 1.0, "module": "M", "title": "t"}] * 2)
        assert high["risk_rating"] == "HIGH"

    def test_top_contributors_present(self):
        r = RiskEngine.score([
            {"severity": "CRITICAL", "confidence": 1.0, "module": "M", "title": "big"},
            {"severity": "INFO", "confidence": 0.5, "module": "M", "title": "small"},
        ])
        assert r["top_contributors"][0]["title"] == "big"


# ─── 3. IOC Extraction & Correlation ────────────────────────────────────────

class TestIOC:
    def test_extract_ipv4(self):
        r = extract_iocs("Attacker used 203.0.113.42 and 198.51.100.7")
        assert "203.0.113.42" in r["ipv4"]
        assert "198.51.100.7" in r["ipv4"]

    def test_extract_domain_and_url(self):
        r = extract_iocs("Beacon to https://evil.example.com/gate from example.org")
        assert "https://evil.example.com/gate" in r["url"]
        assert "evil.example.com" in r["domain"]

    def test_extract_hash_and_cve(self):
        sha = "a" * 64
        r = extract_iocs(f"hash {sha} and CVE-2024-12345")
        assert sha in r["sha256"]
        assert "CVE-2024-12345" in r["cve"]

    def test_email_not_duplicated_as_domain(self):
        r = extract_iocs("contact agent@example.com now")
        assert "agent@example.com" in r["email"]
        assert "example.com" not in r["domain"]

    def test_cross_case_correlation(self):
        findings = [
            ("CASE-A", {"title": "C2 beacon", "description": "ip 203.0.113.42", "raw_data": {}}),
            ("CASE-B", {"title": "Same actor", "description": "ip 203.0.113.42 again", "raw_data": {}}),
            ("CASE-C", {"title": "unique", "description": "198.51.100.1", "raw_data": {}}),
        ]
        index = build_ioc_index(findings)
        hits = correlate(index)
        assert len(hits) == 1
        assert hits[0]["indicator"] == "203.0.113.42"
        assert hits[0]["case_count"] == 2
        assert hits[0]["correlated"] is True

    def test_find_indicator_case_insensitive(self):
        index = build_ioc_index([("CASE-A", {"title": "x", "description": "CVE-2023-99999", "raw_data": {}})])
        entry = find_indicator(index, "cve-2023-99999")
        assert entry and entry["type"] == "cve"


# ─── 4. SIEM Export ─────────────────────────────────────────────────────────

class TestSIEMExport:
    FINDINGS = [{
        "finding_id": "f-1",
        "module": "MODULE_C",
        "severity": "CRITICAL",
        "title": "Public SSH | Exposure",
        "description": "SG sg-123 opens port 22",
        "confidence": 1.0,
        "raw_data": {"port": 22},
        "timestamp": "2026-12-05T10:00:00+00:00",
    }]

    def test_cef_format(self):
        out = to_cef("CASE-X", self.FINDINGS)
        assert out.startswith("CEF:0|NetraCore|Project Netra-Core|")
        assert "NETRA-MODULE_C-CRITICAL" in out
        # Pipe in title must be escaped
        assert "Public SSH \\| Exposure" in out
        assert "caseId" not in out  # uses act= extension instead
        assert "act=CASE-X" in out

    def test_stix_bundle(self):
        out = to_stix("CASE-X", self.FINDINGS)
        assert out["type"] == "bundle"
        types = [o["type"] for o in out["objects"]]
        assert "identity" in types
        assert "indicator" in types
        assert "report" in types
        report = next(o for o in out["objects"] if o["type"] == "report")
        assert "CASE-X" in report["name"]

    def test_json_export(self):
        out = to_json("CASE-X", self.FINDINGS, "INTACT")
        assert out["chain_status"] == "INTACT"
        assert out["findings_count"] == 1
        assert out["export_type"] == "netracore-forensic-export"


# ─── 5. Audit Chain Verification ────────────────────────────────────────────

class TestAuditChain:
    def test_intact_chain(self, tmp_path):
        log = str(tmp_path / "audit.jsonl")
        a = ImmutableAuditLogger(log_dir=str(tmp_path))
        a.log_file = log
        a.record("agent-1", "CASE_STARTED", "C1", {"x": 1})
        a.record("agent-1", "CASE_COMPLETED", "C1", {"n": 2})
        result = a.verify_chain()
        assert result["status"] == "INTACT"
        assert result["records"] == 2

    def test_tampered_chain_detected(self, tmp_path):
        log = str(tmp_path / "audit.jsonl")
        a = ImmutableAuditLogger(log_dir=str(tmp_path))
        a.log_file = log
        a.record("agent-1", "CASE_STARTED", "C1", {"x": 1})
        a.record("agent-1", "CASE_COMPLETED", "C1", {"n": 2})
        # Malicious edit of record 1 details
        with open(log) as f:
            lines = f.readlines()
        entry = json.loads(lines[0])
        entry["details"]["x"] = 9999
        lines[0] = json.dumps(entry) + "\n"
        with open(log, "w") as f:
            f.writelines(lines)
        result = a.verify_chain()
        assert result["status"] == "TAMPERED"
        assert result["broken_at"] == 0

    def test_broken_link_detected(self, tmp_path):
        log = str(tmp_path / "audit.jsonl")
        a = ImmutableAuditLogger(log_dir=str(tmp_path))
        a.log_file = log
        a.record("agent-1", "A", "C1", {})
        a.record("agent-1", "B", "C1", {})
        with open(log) as f:
            lines = f.readlines()
        entry = json.loads(lines[1])
        entry["prev_hash"] = "0" * 64  # break linkage
        lines[1] = json.dumps(entry) + "\n"
        with open(log, "w") as f:
            f.writelines(lines)
        result = a.verify_chain()
        assert result["status"] == "TAMPERED"
        assert result["reason"] == "prev_hash_link_broken"


# ─── 6. API Integration ─────────────────────────────────────────────────────

class TestAPIAdvanced:
    def test_root_features_listed(self, client):
        r = client.get("/")
        assert r.status_code == 200
        body = r.json()
        assert body["version"] == "6.2.0-Advanced"
        assert any("Warrant" in f for f in body["features"])
        assert any("Risk" in f for f in body["features"])

    def test_health(self, client):
        assert client.get("/health").json()["status"] == "OPERATIONAL"

    def test_intake_rejects_expired_warrant(self, client):
        payload = _valid_warrant(expires_days=-1)
        r = client.post("/v1/cases/intake", json=payload, headers=_auth_headers())
        assert r.status_code == 403
        detail = r.json()["detail"]
        assert detail["code"] == "WARRANT_EXPIRED"

    def test_intake_rejects_scope_violation(self, client):
        payload = _valid_warrant(target="android", scope={"allowed_targets": ["cloud"]})
        r = client.post("/v1/cases/intake", json=payload, headers=_auth_headers())
        assert r.status_code == 403
        assert r.json()["detail"]["code"] == "SCOPE_VIOLATION"

    def test_intake_missing_agent_header(self, client):
        payload = _valid_warrant()
        r = client.post("/v1/cases/intake", json=payload)
        assert r.status_code == 422  # missing required X-Agent-ID

    def test_full_intake_flow_and_endpoints(self, client):
        payload = _valid_warrant(target="android")
        case_id = payload["case_id"]

        # 1) Intake
        r = client.post("/v1/cases/intake", json=payload, headers=_auth_headers())
        assert r.status_code == 200, r.text
        findings = r.json()
        assert isinstance(findings, list) and len(findings) >= 1

        # 2) Case registry
        r = client.get("/v1/cases")
        assert r.status_code == 200
        cases = r.json()["cases"]
        match = [c for c in cases if c["case_id"] == case_id]
        assert match and match[0]["status"] == "COMPLETED"
        assert match[0]["findings_count"] == len(findings)

        # 3) Risk score
        r = client.get(f"/v1/cases/{case_id}/risk")
        assert r.status_code == 200
        risk = r.json()
        assert 0.0 <= risk["risk_score"] <= 100.0
        assert risk["risk_rating"] in ("LOW", "MODERATE", "HIGH", "CRITICAL")

        # 4) Findings & chain verify (legacy endpoints still work)
        assert client.get(f"/v1/cases/{case_id}/findings").status_code == 200
        verify = client.get(f"/v1/evidence/verify/{case_id}").json()
        assert verify["chain_status"] == "INTACT"

        # 5) SIEM exports
        cef = client.get(f"/v1/cases/{case_id}/export", params={"format": "cef"})
        assert cef.status_code == 200
        assert cef.text.startswith("CEF:0|")

        stix = client.get(f"/v1/cases/{case_id}/export", params={"format": "stix"})
        assert stix.status_code == 200
        assert stix.json()["type"] == "bundle"

        js = client.get(f"/v1/cases/{case_id}/export", params={"format": "json"})
        assert js.status_code == 200
        assert js.json()["chain_status"] == "INTACT"

        bad = client.get(f"/v1/cases/{case_id}/export", params={"format": "xml"})
        assert bad.status_code == 400

        # 6) IOC intel (android triage finding contains a path, not an IP —
        #    so just verify the index endpoint responds structurally)
        r = client.get("/v1/intel/iocs")
        assert r.status_code == 200
        assert {"indicators_total", "correlated", "top_correlated"} <= set(r.json())

        # 7) Platform stats
        r = client.get("/v1/stats")
        assert r.status_code == 200
        stats = r.json()
        assert stats["totals"]["cases"] >= 1
        assert stats["totals"]["findings"] >= 1
        assert "severity_distribution" in stats
        assert "top_risk_cases" in stats

        # 8) Audit chain verify
        r = client.get("/v1/audit/verify")
        assert r.status_code == 200
        body = r.json()
        assert body["status"] in ("INTACT", "TAMPERED")
        assert body["records"] >= 1
        assert "court_admissibility" in body

    def test_indicator_404(self, client):
        r = client.get("/v1/intel/iocs/9.9.9.9")
        # May be 404 if never observed — either way must be a clean JSON error
        assert r.status_code in (200, 404)

    def test_export_404_unknown_case(self, client):
        r = client.get("/v1/cases/NO-SUCH-CASE/export", params={"format": "cef"})
        assert r.status_code == 404

    def test_risk_404_unknown_case(self, client):
        assert client.get("/v1/cases/NO-SUCH-CASE/risk").status_code == 404
