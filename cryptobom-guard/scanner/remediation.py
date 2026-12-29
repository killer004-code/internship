from collections import defaultdict


def build_remediation_plan(findings):
    grouped = defaultdict(list)
    for finding in findings:
        grouped[finding.algorithm].append(finding)
    if not grouped:
        return "# CryptoBOM-Guard remediation plan\n\nNo findings require remediation.\n"

    lines = ["# CryptoBOM-Guard remediation plan", "", "| Algorithm | Severity | Occurrences | Action |", "|---|---|---:|---|"]
    for algorithm in sorted(grouped):
        items = grouped[algorithm]
        severity = max(items, key=lambda item: item.risk_score).severity
        recommendation = items[0].recommendation.replace("|", "\\|")
        lines.append(f"| {algorithm} | {severity} | {len(items)} | {recommendation} |")
    lines.extend(["", "Review each source location before applying changes automatically.", ""])
    return "\n".join(lines)
