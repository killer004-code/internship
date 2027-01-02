import fnmatch
import hashlib
from pathlib import Path
from .models import Finding
from .rules import COMPILED_RULES, recommendation

EXTENSIONS = {".py", ".java", ".go", ".c", ".h", ".cc", ".cpp", ".hpp", ".js", ".ts", ".rs", ".toml", ".yaml", ".yml", ".json", ".properties"}
DEFAULT_EXCLUDES = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "target"}


def is_excluded(path: Path, root_path: Path, exclude=None) -> bool:
    try:
        rel_parts = path.relative_to(root_path).parts
        rel_posix = path.relative_to(root_path).as_posix()
    except ValueError:
        rel_parts = path.parts
        rel_posix = path.name

    if any(part in DEFAULT_EXCLUDES for part in rel_parts[:-1]):
        return True

    for pattern in exclude or ():
        normalized = pattern.replace("\\", "/").strip()
        if not normalized:
            continue
        if (
            fnmatch.fnmatch(rel_posix, normalized)
            or fnmatch.fnmatch(path.name, normalized)
            or any(fnmatch.fnmatch(part, normalized) for part in rel_parts)
        ):
            return True
    return False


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


def scan_path(root: str, exclude=None):
    root_path = Path(root).resolve()
    if not root_path.exists():
        raise FileNotFoundError(f"Scan path does not exist: {root}")
    asset = root_path.name or "scanned-asset"
    if root_path.is_file():
        files = [root_path]
    else:
        files = [
            p
            for p in root_path.rglob("*")
            if p.is_file() and p.suffix.lower() in EXTENSIONS and not is_excluded(p, root_path, exclude)
        ]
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
