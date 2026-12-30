"""Helpers for turning a CBOM into a concise risk-analysis report."""

from datetime import datetime, timezone


def build_risk_summary(report):
    """Return a stable, presentation-friendly summary for a CBOM report."""
    extension = report.get("x-cryptobom-guard", {})
    findings = extension.get("findings", [])
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in findings:
        severity = str(finding.get("severity", "low")).lower()
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

    return {
        "reportType": "CryptoBOM-Guard Risk Analysis",
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "inventory": report.get("metadata", {}).get("component", {}).get("name"),
        "riskScore": extension.get("riskScore", 0),
        "totalFindings": len(findings),
        "quantumVulnerable": sum(1 for finding in findings if finding.get("quantum_vulnerable")),
        "severityCounts": severity_counts,
        "findings": findings,
    }
