from dataclasses import dataclass


@dataclass(frozen=True)
class PolicyResult:
    allowed: bool
    max_score: int
    violations: tuple[str, ...]

    def to_dict(self):
        return {
            "allowed": self.allowed,
            "maxScore": self.max_score,
            "violations": list(self.violations),
        }


def evaluate_policy(findings, max_score=70, blocked_severities=("critical",)):
    violations = []
    observed_max = max((finding.risk_score for finding in findings), default=0)
    if observed_max > max_score:
        violations.append(f"Maximum risk score {observed_max} exceeds policy limit {max_score}")
    for finding in findings:
        if finding.severity.lower() in {severity.lower() for severity in blocked_severities}:
            violations.append(
                f"{finding.severity} finding: {finding.algorithm} at {finding.source}:{finding.line}"
            )
    return PolicyResult(not violations, observed_max, tuple(violations))
