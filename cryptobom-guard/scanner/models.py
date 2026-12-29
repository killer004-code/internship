from dataclasses import dataclass, asdict
from typing import Optional


@dataclass
class Finding:
    asset: str
    source: str
    line: int
    algorithm: str
    category: str
    severity: str
    quantum_vulnerable: bool
    risk_score: int
    evidence: str
    recommendation: str
    owner: Optional[str] = None

    def to_dict(self):
        return asdict(self)
