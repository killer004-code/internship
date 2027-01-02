from pathlib import Path

from .binary import scan_binary_path
from .cbom import build_cbom
from .engine import scan_path
from .inventory import discover_deployment_assets
from .discovery import discover_services
from .policy import evaluate_policy
from .remediation import build_remediation_plan


def run_discovery_audit(root: str, max_score=70, exclude=None):
    root_path = Path(root).resolve()
    if not root_path.exists():
        raise FileNotFoundError(f"Scan path does not exist: {root}")
    source_findings = scan_path(str(root_path), exclude=exclude)
    binary_findings = scan_binary_path(str(root_path))
    findings = source_findings + binary_findings
    report = build_cbom(str(root_path), findings, asset_name=root_path.name)
    policy = evaluate_policy(findings, max_score=max_score)
    report["x-cryptobom-guard"].update(
        {
            "sourceFindings": len(source_findings),
            "binaryFindings": len(binary_findings),
            "deploymentAssets": discover_deployment_assets(str(root_path)),
            "services": discover_services(str(root_path)),
            "policy": policy.to_dict(),
            "remediationPlan": build_remediation_plan(findings),
        }
    )
    return report
