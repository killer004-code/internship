from pathlib import Path


def discover_deployment_assets(root: str):
    root_path = Path(root).resolve()
    if not root_path.exists():
        raise FileNotFoundError(f"Scan path does not exist: {root}")
    files = [root_path] if root_path.is_file() else [path for path in root_path.rglob("*") if path.is_file()]
    containers = []
    kubernetes = []
    for path in files:
        name = path.name.lower()
        if name == "dockerfile" or name.startswith("dockerfile.") or name.startswith("docker-compose"):
            containers.append({"type": "container-definition", "path": str(path)})
        if path.suffix.lower() in {".yaml", ".yml", ".json"}:
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if "kind:" in text or '"kind"' in text:
                kubernetes.append({"type": "kubernetes-manifest", "path": str(path)})
    return {"containers": containers, "kubernetes": kubernetes}
