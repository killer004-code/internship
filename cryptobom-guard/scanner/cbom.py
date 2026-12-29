from datetime import datetime, timezone
from pathlib import Path

from .engine import content_hash


def build_cbom(root, findings, asset_name=None):
    max_score = max((f.risk_score for f in findings), default=0)
    display_name = asset_name or Path(root).name or str(root)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:cryptobom-guard-{content_hash(root)[:24]}",
        "version": 1,
        "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(), "tools": [{"vendor": "CryptoBOM-Guard", "name": "source-scanner", "version": "0.1.0"}], "component": {"type": "application", "name": display_name}},
        "components": [{"type": "library", "name": f.algorithm, "version": "detected", "purl": f"pkg:generic/{f.algorithm.lower().replace('-', '_')}", "properties": [{"name": "crypto:category", "value": f.category}, {"name": "crypto:quantumVulnerable", "value": str(f.quantum_vulnerable).lower()}, {"name": "crypto:riskScore", "value": str(f.risk_score)}]} for f in findings],
        "properties": [{"name": "cryptobom:findings", "value": str(len(findings))}, {"name": "cryptobom:maxRiskScore", "value": str(max_score)}],
        "x-cryptobom-guard": {"findings": [f.to_dict() for f in findings], "riskScore": max_score},
    }
