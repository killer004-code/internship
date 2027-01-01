from datetime import datetime, timezone
from pathlib import Path

from .engine import content_hash
from .reporting import summarize_risk_metrics


def build_cbom(root, findings, asset_name=None):
    metrics = summarize_risk_metrics(findings)
    max_score = metrics["riskScore"]
    display_name = asset_name or Path(root).name or str(root)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:cryptobom-guard-{content_hash(root)[:24]}",
        "version": 1,
        "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(), "tools": [{"vendor": "CryptoBOM-Guard", "name": "source-scanner", "version": "0.1.0"}], "component": {"type": "application", "name": display_name}},
        "components": [{"type": "library", "name": f.algorithm, "version": "detected", "purl": f"pkg:generic/{f.algorithm.lower().replace('-', '_')}", "properties": [{"name": "crypto:category", "value": f.category}, {"name": "crypto:quantumVulnerable", "value": str(f.quantum_vulnerable).lower()}, {"name": "crypto:riskScore", "value": str(f.risk_score)}]} for f in findings],
        "properties": [
            {"name": "cryptobom:findings", "value": str(len(findings))},
            {"name": "cryptobom:maxRiskScore", "value": str(max_score)},
            {"name": "cryptobom:riskLevel", "value": metrics["riskLevel"]},
            {"name": "cryptobom:quantumReadinessScore", "value": str(metrics["quantumReadinessScore"])},
        ],
        "x-cryptobom-guard": {
            "findings": [f.to_dict() for f in findings],
            "riskScore": max_score,
            "averageRiskScore": metrics["averageRiskScore"],
            "riskLevel": metrics["riskLevel"],
            "quantumReadinessScore": metrics["quantumReadinessScore"],
            "pqcAdopted": metrics["pqcAdopted"],
            "severityCounts": metrics["severityCounts"],
            "categoryCounts": metrics["categoryCounts"],
            "algorithmCounts": metrics["algorithmCounts"],
        },
    }
