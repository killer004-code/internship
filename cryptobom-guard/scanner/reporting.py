"""Helpers for turning a CBOM into a concise risk-analysis report."""

from datetime import datetime, timezone


def _field(item, key, default=None):
    if isinstance(item, dict):
        return item.get(key, default)
    return getattr(item, key, default)


def classify_risk_level(score: int) -> str:
    if score <= 0:
        return "none"
    if score >= 90:
        return "critical"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def compute_quantum_readiness(findings) -> int:
    """Return a 0-100 post-quantum readiness score (higher is more ready)."""
    if not findings:
        return 100

    total = len(findings)
    quantum_items = [item for item in findings if _field(item, "quantum_vulnerable", False)]
    pqc_items = [item for item in findings if str(_field(item, "category", "")).lower() == "pqc"]
    has_critical_legacy = any(
        str(_field(item, "severity", "")).lower() == "critical" and not _field(item, "quantum_vulnerable", False)
        for item in findings
    )

    quantum_ratio_penalty = round((len(quantum_items) / total) * 65)
    max_quantum_score = max((int(_field(item, "risk_score", 0)) for item in quantum_items), default=0)
    quantum_severity_penalty = round((max_quantum_score / 100) * 25)
    legacy_penalty = 10 if has_critical_legacy else 0
    pqc_bonus = 5 if pqc_items and not has_critical_legacy and not quantum_items else 0

    readiness = 100 - quantum_ratio_penalty - quantum_severity_penalty - legacy_penalty + pqc_bonus
    return max(0, min(100, readiness))


def summarize_risk_metrics(findings) -> dict:
    """Compute risk score, severity/category/algorithm breakdowns, and PQC readiness."""
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    category_counts = {}
    algorithm_counts = {}
    scores = []
    quantum_vulnerable = 0
    pqc_adopted = 0

    for finding in findings:
        severity = str(_field(finding, "severity", "low")).lower()
        severity_counts[severity] = severity_counts.get(severity, 0) + 1

        category = str(_field(finding, "category", "unknown")).lower()
        category_counts[category] = category_counts.get(category, 0) + 1
        if category == "pqc":
            pqc_adopted += 1

        algorithm = str(_field(finding, "algorithm", "unknown"))
        algorithm_counts[algorithm] = algorithm_counts.get(algorithm, 0) + 1

        score = int(_field(finding, "risk_score", 0))
        scores.append(score)

        if _field(finding, "quantum_vulnerable", False):
            quantum_vulnerable += 1

    max_score = max(scores, default=0)
    avg_score = round(sum(scores) / len(scores), 1) if scores else 0.0
    sorted_algorithms = dict(
        sorted(algorithm_counts.items(), key=lambda pair: (-pair[1], pair[0]))
    )

    return {
        "riskScore": max_score,
        "averageRiskScore": avg_score,
        "riskLevel": classify_risk_level(max_score),
        "quantumReadinessScore": compute_quantum_readiness(findings),
        "totalFindings": len(findings),
        "quantumVulnerable": quantum_vulnerable,
        "pqcAdopted": pqc_adopted,
        "severityCounts": severity_counts,
        "categoryCounts": category_counts,
        "algorithmCounts": sorted_algorithms,
    }


def build_risk_summary(report):
    """Return a stable, presentation-friendly summary for a CBOM report."""
    extension = report.get("x-cryptobom-guard", {})
    findings = extension.get("findings", [])
    metrics = summarize_risk_metrics(findings)

    return {
        "reportType": "CryptoBOM-Guard Risk Analysis",
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "inventory": report.get("metadata", {}).get("component", {}).get("name"),
        "riskScore": extension.get("riskScore", metrics["riskScore"]),
        "averageRiskScore": metrics["averageRiskScore"],
        "riskLevel": metrics["riskLevel"],
        "quantumReadinessScore": metrics["quantumReadinessScore"],
        "totalFindings": metrics["totalFindings"],
        "quantumVulnerable": metrics["quantumVulnerable"],
        "pqcAdopted": metrics["pqcAdopted"],
        "severityCounts": metrics["severityCounts"],
        "categoryCounts": metrics["categoryCounts"],
        "algorithmCounts": metrics["algorithmCounts"],
        "findings": findings,
    }
