import re
from pathlib import Path

from .models import Finding
from .rules import RULES, recommendation


BINARY_EXTENSIONS = {".bin", ".elf", ".so", ".dll", ".exe", ".class", ".wasm", ".a", ".o"}
_COMPILED_BINARY_RULES = [
    (rule, re.compile(rule["pattern"].encode("ascii"), re.IGNORECASE))
    for rule in RULES
]


def _looks_binary(path: Path, data: bytes) -> bool:
    return path.suffix.lower() in BINARY_EXTENSIONS or b"\x00" in data[:4096]


def scan_binary_file(path: Path, asset: str):
    try:
        data = path.read_bytes()
    except OSError:
        return []
    if not _looks_binary(path, data):
        return []

    findings = []
    for rule, pattern in _COMPILED_BINARY_RULES:
        for match in pattern.finditer(data):
            start = max(0, match.start() - 32)
            end = min(len(data), match.end() + 32)
            evidence = data[start:end].decode("utf-8", errors="replace").replace("\x00", " ").strip()
            findings.append(
                Finding(
                    asset,
                    str(path),
                    match.start(),
                    rule["algorithm"],
                    rule["category"],
                    rule["severity"],
                    rule["quantum"],
                    rule["score"],
                    evidence[:240],
                    recommendation(rule["algorithm"]),
                )
            )
    return findings


def scan_binary_path(root: str):
    root_path = Path(root).resolve()
    if not root_path.exists():
        raise FileNotFoundError(f"Scan path does not exist: {root}")
    asset = root_path.name or "scanned-asset"
    files = [root_path] if root_path.is_file() else [p for p in root_path.rglob("*") if p.is_file()]
    findings = []
    for path in files:
        findings.extend(scan_binary_file(path, asset))
    return findings
