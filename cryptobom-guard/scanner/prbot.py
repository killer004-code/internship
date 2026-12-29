from pathlib import Path
import json
from urllib.parse import quote
from urllib.request import Request, urlopen

from .remediation import build_remediation_plan


def build_remediation_plan_from_dicts(findings):
    class FindingView:
        def __init__(self, item):
            self.algorithm = item.get("algorithm", "unknown")
            self.severity = item.get("severity", "unknown")
            self.risk_score = item.get("risk_score", 0)
            self.recommendation = item.get("recommendation", "Review usage.")

    return build_remediation_plan([FindingView(item) for item in findings])


def build_pull_request_payload(report, branch="cryptobom-guard/remediation"):
    extension = report.get("x-cryptobom-guard", {})
    findings = extension.get("findings", [])
    return {
        "title": "Remediate cryptographic findings from CryptoBOM-Guard",
        "head": branch,
        "base": "main",
        "labels": ["security", "cryptography", "automated-review"],
        "body": "## CryptoBOM-Guard findings\n\n"
        f"Risk score: **{extension.get('riskScore', 0)}**\n\n"
        f"Findings: **{len(findings)}**\n\n"
        + build_remediation_plan_from_dicts(findings),
    }


def write_pull_request_payload(report_path: str, output_path: str):
    report = json.loads(Path(report_path).read_text(encoding="utf-8"))
    payload = build_pull_request_payload(report)
    Path(output_path).write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def publish_pull_request(provider: str, repository: str, payload: dict, token: str):
    if not token:
        raise ValueError("A repository token is required to publish a pull request")
    if provider == "github":
        endpoint = f"https://api.github.com/repos/{repository}/pulls"
        body = {"title": payload["title"], "head": payload["head"], "base": payload["base"], "body": payload["body"]}
        headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "User-Agent": "CryptoBOM-Guard"}
    elif provider == "gitlab":
        endpoint = f"https://gitlab.com/api/v4/projects/{quote(repository, safe='')}/merge_requests"
        body = {"title": payload["title"], "source_branch": payload["head"], "target_branch": payload["base"], "description": payload["body"]}
        headers = {"PRIVATE-TOKEN": token, "User-Agent": "CryptoBOM-Guard"}
    else:
        raise ValueError("provider must be github or gitlab")
    request = Request(endpoint, data=json.dumps(body).encode("utf-8"), headers={**headers, "Content-Type": "application/json"}, method="POST")
    with urlopen(request, timeout=20) as response:
        return json.loads(response.read().decode("utf-8"))
