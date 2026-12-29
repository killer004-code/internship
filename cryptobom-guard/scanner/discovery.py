import re
from pathlib import Path
from urllib.parse import urlparse

from .tls import fingerprint_endpoint


URL_PATTERN = re.compile(r"https?://[A-Za-z0-9_.-]+(?::\d+)?(?:/[A-Za-z0-9_./-]*)?")


def discover_services(root: str):
    root_path = Path(root).resolve()
    if not root_path.exists():
        raise FileNotFoundError(f"Discovery path does not exist: {root}")
    files = [root_path] if root_path.is_file() else [path for path in root_path.rglob("*") if path.is_file()]
    services = {}
    for path in files:
        if path.suffix.lower() not in {".py", ".go", ".java", ".js", ".ts", ".yaml", ".yml", ".json", ".env", ".properties"}:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for url in URL_PATTERN.findall(text):
            parsed = urlparse(url)
            key = url.rstrip("/")
            services.setdefault(key, {"url": key, "scheme": parsed.scheme, "host": parsed.hostname, "port": parsed.port or (443 if parsed.scheme == "https" else 80), "sources": []})
            services[key]["sources"].append(str(path))
    return list(services.values())


def probe_services(services):
    results = []
    for service in services:
        item = dict(service)
        if service["scheme"] == "https":
            try:
                item["tls"] = fingerprint_endpoint(service["host"], service["port"], service["host"])
                item["status"] = "reachable"
            except (OSError, ValueError):
                item["status"] = "unreachable"
        else:
            item["status"] = "discovered"
        results.append(item)
    return results
