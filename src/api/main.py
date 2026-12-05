"""
Production Enterprise API Gateway v6.2.0 - Advanced Features
"""
import logging
import json
import os
import traceback
from fastapi import FastAPI, HTTPException, Depends, Header, WebSocket, WebSocketDisconnect, Request
from fastapi.responses import FileResponse, JSONResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from typing import List

from src.core.models import CaseIntakeRequest, Finding
from src.core.orchestrator import ForensicOrchestrator
from src.core.audit import ImmutableAuditLogger
from src.core.database import EvidenceVault
from src.core.report_generator import ForensicReportGenerator
from src.core.warrant import WarrantValidator, WarrantInvalid
from src.core.risk import RiskEngine
from src.core.ioc import build_ioc_index, correlate, find_indicator
from src.core.siem_export import to_cef, to_stix, to_json
from src.core.analytics import build_analytics

logging.basicConfig(level=logging.INFO, format='%(asctime)s | %(name)s | %(levelname)s | %(message)s')
logger = logging.getLogger("netra.api")

# ─── Rate Limiter ──────────────────────────────────────────────────────────
limiter = Limiter(key_func=get_remote_address)

app = FastAPI(
    title="Project Netra-Core API",
    version="6.2.0-Advanced",
    description="Government Cyber-Defense & Forensic Engine"
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


# ─── Global Exception Handler (catches ALL unhandled errors) ───────────────
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """Catches any unhandled exception and returns structured JSON error."""
    error_id = os.urandom(8).hex()
    tb = traceback.format_exc()
    logger.error(f"Unhandled exception [{error_id}]: {exc}\n{tb}")
    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal Server Error",
            "error_id": error_id,
            "detail": str(exc),
            "type": exc.__class__.__name__
        }
    )


# ─── Optional Observability ────────────────────────────────────────────────
try:
    from src.core.observability import setup_observability, traced
    setup_observability(app, otlp_endpoint=os.getenv("OTLP_ENDPOINT"))
    OTEL_ON = True
except ImportError:
    def traced(name=None):
        def d(fn): return fn
        return d
    OTEL_ON = False
    logger.info("OpenTelemetry not available")


# ─── Dependencies ──────────────────────────────────────────────────────────
audit_logger = ImmutableAuditLogger()
vault = EvidenceVault()
warrant_validator = WarrantValidator()

from src.modules.module_a import AndroidTriageModule
from src.modules.module_b import SteganalysisModule
from src.modules.module_c import CloudAuditModule
from src.modules.module_d import LegalNLPModule

modules = {
    "MODULE_A": AndroidTriageModule(),
    "MODULE_B": SteganalysisModule(),
    "MODULE_C": CloudAuditModule(),
    "MODULE_D": LegalNLPModule(),
}


class ConnectionManager:
    def __init__(self):
        self.active_connections = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast_critical_event(self, message: dict):
        dead = []
        for conn in self.active_connections:
            try:
                await conn.send_json(message)
            except Exception:
                dead.append(conn)
        for c in dead:
            self.disconnect(c)


manager = ConnectionManager()
orchestrator = ForensicOrchestrator(modules, audit_logger, vault, soc_manager=manager)


def get_orchestrator(): return orchestrator
def get_vault(): return vault


@app.on_event("startup")
async def startup_event():
    from seed_legal_db import seed_legal_vault
    if not os.path.exists("data/legal_knowledge.db"):
        seed_legal_vault()
    logger.info("API v6.2.0 started with global error handler")


# ─── Endpoints ─────────────────────────────────────────────────────────────

@app.get("/")
@limiter.limit("60/minute")
async def root(request: Request):
    return {
        "service": "Project Netra-Core",
        "version": "6.2.0-Advanced",
        "status": "OPERATIONAL",
        "otel_active": OTEL_ON,
        "features": [
            "Zero-Trust Warrant Gate v2 (Expiry + Scope + Issuer Trust)",
            "HMAC-SHA256 Evidence Ledger",
            "Rate Limiting (SlowAPI)",
            "WebSocket SOC Alerts",
            "Signed SOAR Webhooks (HMAC)",
            "FTS5 Legal NLP",
            "Pure Python Image Forensics",
            "Case Risk Scoring Engine",
            "Cross-Case IOC Correlation",
            "SIEM Export (CEF / STIX 2.1)",
            "Audit Chain Verification",
            "Global Error Handler"
        ]
    }


@app.get("/health")
async def health():
    return {"status": "OPERATIONAL", "classification": "RESTRICTED"}


@app.post("/v1/cases/intake", response_model=List[Finding])
@limiter.limit("30/minute")
@traced("case_intake")
async def intake_case(
    request: Request,
    case_request: CaseIntakeRequest,
    x_agent_id: str = Header(..., alias="X-Agent-ID"),
    orch: ForensicOrchestrator = Depends(get_orchestrator),
):
    if not case_request.legal_authority.warrant_id:
        raise HTTPException(status_code=403, detail="Legal authority missing")

    # ADVANCED: Zero-Trust Warrant v2 — expiry, scope & issuer validation
    try:
        warrant_validator.validate(case_request.legal_authority, case_request.target_type)
    except WarrantInvalid as e:
        audit_logger.record(
            x_agent_id, "WARRANT_REJECTED", case_request.case_id,
            {"code": e.code, "reason": e.reason}, status="DENIED",
        )
        raise HTTPException(
            status_code=403,
            detail={"error": "Warrant rejected by zero-trust gate",
                    "code": e.code, "reason": e.reason},
        )

    vault.register_case(
        case_request.case_id,
        case_request.target_type,
        case_request.priority,
        case_request.legal_authority.warrant_id,
    )
    try:
        findings = await orch.execute_case(case_request, actor=x_agent_id)
        vault.complete_case(case_request.case_id, len(findings))
    except Exception:
        vault.complete_case(case_request.case_id, 0, status="FAILED")
        raise
    return findings


@app.get("/v1/cases/{case_id}/findings")
@limiter.limit("60/minute")
async def get_findings(request: Request, case_id: str, v: EvidenceVault = Depends(get_vault)):
    findings = v.get_case_findings(case_id)
    if not findings:
        raise HTTPException(status_code=404, detail="No evidence found")
    return findings


@app.get("/v1/evidence/verify/{case_id}")
@limiter.limit("30/minute")
async def verify_evidence_chain(request: Request, case_id: str, v: EvidenceVault = Depends(get_vault)):
    chain = v.get_case_chain(case_id)
    if not chain:
        raise HTTPException(status_code=404, detail="No chain")
    valid, prev = True, "GENESIS"
    for raw, p, c, sig in chain:
        if p != prev or not v.seal.verify(json.loads(raw), p, c, sig):
            valid = False
            break
        prev = c
    return {
        "case_id": case_id,
        "chain_status": "INTACT" if valid else "TAMPERED",
        "court_admissibility": "VALID" if valid else "REJECTED",
        "records": len(chain)
    }


@app.get("/v1/cases/{case_id}/report/pdf")
@limiter.limit("5/minute")
async def download_report(request: Request, case_id: str, v: EvidenceVault = Depends(get_vault)):
    generator = ForensicReportGenerator(v)
    out = f"data/reports/{case_id}.pdf"
    os.makedirs("data/reports", exist_ok=True)
    result = generator.generate_pdf(case_id, out)
    if result["status"] == "ERROR":
        raise HTTPException(status_code=404, detail=result["message"])
    return FileResponse(out, media_type="application/pdf", filename=f"NetraCore_{case_id}.pdf")


# ─── ADVANCED FEATURES v6.2 ────────────────────────────────────────────────

@app.get("/v1/cases")
@limiter.limit("60/minute")
async def list_cases(request: Request, v: EvidenceVault = Depends(get_vault)):
    """Case lifecycle registry — every case with status & finding counts."""
    return {"cases": v.list_cases()}


@app.get("/v1/cases/{case_id}/risk")
@limiter.limit("60/minute")
@traced("case_risk_score")
async def case_risk_score(request: Request, case_id: str, v: EvidenceVault = Depends(get_vault)):
    """Advanced risk scoring: severity × confidence → 0-100 with rating."""
    findings = v.get_case_findings(case_id)
    if not findings:
        raise HTTPException(status_code=404, detail="No evidence found")
    return {"case_id": case_id, **RiskEngine.score(findings)}


@app.get("/v1/intel/iocs")
@limiter.limit("30/minute")
async def global_ioc_index(request: Request, v: EvidenceVault = Depends(get_vault)):
    """Global IOC index extracted from every sealed finding in the vault."""
    index = build_ioc_index(v.get_all_findings())
    return {
        "indicators_total": len(index),
        "correlated": len(correlate(index)),
        "top_correlated": correlate(index)[:20],
    }


@app.get("/v1/intel/iocs/{indicator}")
@limiter.limit("60/minute")
async def lookup_indicator(request: Request, indicator: str, v: EvidenceVault = Depends(get_vault)):
    """Cross-case lookup for a single IOC (IP, domain, hash, CVE, URL...)."""
    index = build_ioc_index(v.get_all_findings())
    entry = find_indicator(index, indicator)
    if not entry:
        raise HTTPException(status_code=404, detail="Indicator not observed in any case")
    return {
        **entry,
        "threat_level": "ELEVATED" if entry["case_count"] > 1 else "OBSERVED",
        "note": ("Indicator recurs across multiple cases — probable linked campaign"
                 if entry["case_count"] > 1 else "Single-case observation"),
    }


@app.get("/v1/cases/{case_id}/export")
@limiter.limit("10/minute")
@traced("siem_export")
async def export_findings(
    request: Request,
    case_id: str,
    format: str = "cef",
    v: EvidenceVault = Depends(get_vault),
):
    """SIEM export — format=cef (Splunk/Sentinel), stix (2.1 bundle), or json."""
    from fastapi.responses import PlainTextResponse, Response

    findings = v.get_case_findings(case_id)
    if not findings:
        raise HTTPException(status_code=404, detail="No evidence found")

    fmt = format.lower()
    if fmt == "cef":
        return PlainTextResponse(to_cef(case_id, findings), media_type="text/plain")
    if fmt == "stix":
        return JSONResponse(to_stix(case_id, findings))
    if fmt == "json":
        # Attach live chain verification to the export
        chain = v.get_case_chain(case_id)
        valid, prev = True, "GENESIS"
        for raw, p, c, sig in chain:
            if p != prev or not v.seal.verify(json.loads(raw), p, c, sig):
                valid = False
                break
            prev = c
        return JSONResponse(to_json(case_id, findings, "INTACT" if valid else "TAMPERED"))
    raise HTTPException(status_code=400, detail="format must be one of: cef, stix, json")


@app.get("/v1/stats")
@limiter.limit("30/minute")
async def platform_stats(request: Request, v: EvidenceVault = Depends(get_vault)):
    """Advanced analytics — severity KPIs, module workload, top risk cases."""
    return build_analytics(v.get_all_findings(), v.list_cases())


@app.get("/v1/audit/verify")
@limiter.limit("30/minute")
async def verify_audit_chain(request: Request):
    """Mathematically verify the JSONL chain-of-custody audit log."""
    result = audit_logger.verify_chain()
    return {
        **result,
        "court_admissibility": "VALID" if result["status"] == "INTACT" else "REJECTED",
    }


@app.websocket("/ws/soc-dashboard")
async def ws_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_json({"status": "pong"})
    except WebSocketDisconnect:
        manager.disconnect(websocket)
