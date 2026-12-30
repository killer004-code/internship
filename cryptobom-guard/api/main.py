import json
import os
import secrets
import ssl
import tempfile
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from scanner.cbom import build_cbom
from scanner.engine import scan_path
from scanner.audit import run_discovery_audit
from scanner.tls import fingerprint_endpoint
from scanner.reporting import build_risk_summary


ROOT = Path(__file__).resolve().parents[1]
REPORT_DIR = Path(os.getenv("CRYPTOBOM_REPORT_DIR", ROOT / "reports"))
REPORT_DIR.mkdir(parents=True, exist_ok=True)
API_KEY = os.getenv("CRYPTOBOM_API_KEY")
ALLOWED_ROOTS = [Path(item).expanduser().resolve() for item in os.getenv("CRYPTOBOM_ALLOWED_ROOTS", "").split(os.pathsep) if item]
ALLOWED_ORIGINS = [item.strip() for item in os.getenv("CRYPTOBOM_ALLOWED_ORIGINS", "*").split(",") if item.strip()]

app = FastAPI(title="CryptoBOM-Guard API", version="0.2.0")
app.add_middleware(CORSMiddleware, allow_origins=ALLOWED_ORIGINS, allow_methods=["*"], allow_headers=["*"])


def require_api_key(x_api_key: Optional[str] = Header(default=None)):
    if API_KEY and (not x_api_key or not secrets.compare_digest(x_api_key, API_KEY)):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


def resolve_scan_target(raw_path: str, label: str):
    target = Path(raw_path).expanduser().resolve()
    if not target.exists():
        raise HTTPException(status_code=404, detail=f"{label} path does not exist: {raw_path}")
    if ALLOWED_ROOTS and not any(target == root or root in target.parents for root in ALLOWED_ROOTS):
        raise HTTPException(status_code=403, detail=f"{label} path is outside the configured allowlist")
    return target


class ScanRequest(BaseModel):
    path: str = Field(..., description="Local repository or file path to scan")
    asset: Optional[str] = Field(default=None, description="Human-readable asset name")


class AuditRequest(ScanRequest):
    max_risk: int = Field(default=70, ge=0, le=100)


class TlsRequest(BaseModel):
    host: str
    port: int = Field(default=443, ge=1, le=65535)
    server_name: Optional[str] = None


def _safe_report_path(scan_id: str) -> Path:
    if not scan_id or scan_id != Path(scan_id).name or scan_id in {".", ".."}:
        raise HTTPException(status_code=400, detail="Invalid scan id")
    path = REPORT_DIR / f"{scan_id}.json"
    if not path.exists():
        raise HTTPException(status_code=404, detail="Scan report not found")
    return path


@app.get("/health")
def health():
    return {"status": "ok", "service": "cryptobom-guard-api", "version": app.version}


@app.post("/v1/scans", status_code=201)
def create_scan(request: ScanRequest, _: None = Depends(require_api_key)):
    target = resolve_scan_target(request.path, "Scan")
    try:
        findings = scan_path(str(target))
    except OSError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    report = build_cbom(str(target), findings, asset_name=request.asset or target.name)
    scan_id = report["serialNumber"].rsplit("-", 1)[-1]
    report["x-cryptobom-guard"]["scanId"] = scan_id
    report["x-cryptobom-guard"]["sourcePath"] = str(target)
    output = REPORT_DIR / f"{scan_id}.json"
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=REPORT_DIR, delete=False) as handle:
        json.dump(report, handle, indent=2)
        temporary = Path(handle.name)
    temporary.replace(output)
    return {"scanId": scan_id, "findings": len(findings), "riskScore": report["x-cryptobom-guard"]["riskScore"], "reportUrl": f"/v1/scans/{scan_id}"}


@app.post("/v1/audits", status_code=201)
def create_audit(request: AuditRequest, _: None = Depends(require_api_key)):
    target = resolve_scan_target(request.path, "Audit")
    try:
        report = run_discovery_audit(str(target), max_score=request.max_risk)
    except OSError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error
    scan_id = report["serialNumber"].rsplit("-", 1)[-1]
    report["x-cryptobom-guard"].update({"scanId": scan_id, "sourcePath": str(target)})
    output = REPORT_DIR / f"{scan_id}.json"
    output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return {"scanId": scan_id, "findings": len(report["x-cryptobom-guard"]["findings"]), "policy": report["x-cryptobom-guard"]["policy"], "reportUrl": f"/v1/scans/{scan_id}"}


@app.post("/v1/tls/fingerprint")
def tls_fingerprint(request: TlsRequest, _: None = Depends(require_api_key)):
    try:
        return fingerprint_endpoint(request.host, request.port, request.server_name)
    except (OSError, ValueError, ssl.SSLError) as error:
        raise HTTPException(status_code=502, detail=f"TLS fingerprint failed: {error}") from error


@app.get("/v1/scans")
def list_scans():
    reports = []
    for path in sorted(REPORT_DIR.glob("*.json"), key=lambda item: item.stat().st_mtime, reverse=True):
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
            extension = report.get("x-cryptobom-guard", {})
            reports.append({"scanId": extension.get("scanId", path.stem), "asset": report.get("metadata", {}).get("component", {}).get("name"), "findings": extension.get("findings", []).__len__(), "riskScore": extension.get("riskScore", 0)})
        except (OSError, json.JSONDecodeError):
            continue
    return {"scans": reports}


@app.get("/v1/scans/{scan_id}")
def get_scan(scan_id: str):
    return json.loads(_safe_report_path(scan_id).read_text(encoding="utf-8"))


@app.get("/v1/scans/{scan_id}/summary")
def get_scan_summary(scan_id: str):
    """Return the compact risk report used by dashboards and report exports."""
    report = json.loads(_safe_report_path(scan_id).read_text(encoding="utf-8"))
    return build_risk_summary(report)
