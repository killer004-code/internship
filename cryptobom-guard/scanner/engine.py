import hashlib
from pathlib import Path
from .models import Finding
from .rules import COMPILED_RULES, recommendation

EXTENSIONS = {".py", ".java", ".go", ".c", ".h", ".cc", ".cpp", ".hpp", ".js", ".ts", ".rs", ".toml", ".yaml", ".yml", ".json", ".properties"}


def scan_file(path: Path, asset: str):
    findings = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return findings
    for line_number, line in enumerate(text.splitlines(), 1):
        for rule, pattern in COMPILED_RULES:
            if pattern.search(line):
                findings.append(Finding(asset, str(path), line_number, rule["algorithm"], rule["category"], rule["severity"], rule["quantum"], rule["score"], line.strip()[:240], recommendation(rule["algorithm"])))
    return findings


def scan_path(root: str):
    root_path = Path(root).resolve()
    if not root_path.exists():
        raise FileNotFoundError(f"Scan path does not exist: {root}")
    asset = root_path.name or "scanned-asset"
    files = [root_path] if root_path.is_file() else [p for p in root_path.rglob("*") if p.is_file() and p.suffix.lower() in EXTENSIONS]
    findings = []
    for path in files:
        findings.extend(scan_file(path, asset))
    return findings


def content_hash(root: str):
    root_path = Path(root)
    if not root_path.exists():
        raise FileNotFoundError(f"Scan path does not exist: {root}")
    digest = hashlib.sha256()
    files = [root_path] if root_path.is_file() else sorted(p for p in root_path.rglob("*") if p.is_file())
    for path in files:
        digest.update(str(path).encode())
        try:
            digest.update(path.read_bytes())
        except OSError:
            pass
    return digest.hexdigest()
