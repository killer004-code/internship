import argparse, json, os, ssl
from pathlib import Path
from .audit import run_discovery_audit
from .engine import scan_path
from .cbom import build_cbom
from .policy import evaluate_policy
from .prbot import build_pull_request_payload, publish_pull_request, write_pull_request_payload
from .reporting import build_risk_summary
from .tls import fingerprint_endpoint
from .discovery import discover_services, probe_services


def main(argv=None):
    parser = argparse.ArgumentParser(description="Scan source code and emit a CryptoBOM-Guard CBOM")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan")
    scan.add_argument("path")
    scan.add_argument("--output", default="cbom.json")
    scan.add_argument("--exclude", action="append", default=[], help="Glob pattern or directory name to exclude")
    scan.add_argument("--summary", action="store_true", help="Print JSON risk summary to stdout")
    gate = sub.add_parser("gate", help="Fail when findings violate the configured risk policy")
    gate.add_argument("path")
    gate.add_argument("--max-risk", type=int, default=70)
    gate.add_argument("--exclude", action="append", default=[], help="Glob pattern or directory name to exclude")
    gate.add_argument("--output", default=None)
    audit = sub.add_parser("audit", help="Run source and binary discovery together")
    audit.add_argument("path")
    audit.add_argument("--max-risk", type=int, default=70)
    audit.add_argument("--exclude", action="append", default=[], help="Glob pattern or directory name to exclude")
    audit.add_argument("--summary", action="store_true", help="Print JSON risk summary to stdout")
    audit.add_argument("--output", default="audit.json")
    tls = sub.add_parser("tls", help="Fingerprint an HTTPS endpoint")
    tls.add_argument("host")
    tls.add_argument("--port", type=int, default=443)
    tls.add_argument("--server-name", default=None)
    tls.add_argument("--output", default=None)
    remediate = sub.add_parser("remediate", help="Generate a dry-run pull-request payload")
    remediate.add_argument("report")
    remediate.add_argument("--output", default="remediation-pr.json")
    discover = sub.add_parser("discover", help="Discover service URLs in project configuration")
    discover.add_argument("path")
    discover.add_argument("--probe", action="store_true", help="Probe discovered HTTPS endpoints")
    discover.add_argument("--output", default="services.json")
    pr_create = sub.add_parser("pr-create", help="Create a GitHub/GitLab PR only when --publish is supplied")
    pr_create.add_argument("report")
    pr_create.add_argument("--provider", choices=["github", "gitlab"], required=True)
    pr_create.add_argument("--repository", required=True, help="owner/name")
    pr_create.add_argument("--token-env", default="CRYPTOBOM_REPO_TOKEN")
    pr_create.add_argument("--publish", action="store_true")
    pr_create.add_argument("--output", default="remediation-pr.json")
    args = parser.parse_args(argv)
    if args.command == "scan":
        findings = scan_path(args.path, exclude=args.exclude)
        report = build_cbom(args.path, findings)
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2), encoding="utf-8")
        if args.summary:
            print(json.dumps(build_risk_summary(report), indent=2))
        else:
            print(f"Scanned {args.path}: {len(findings)} findings, max risk {report['x-cryptobom-guard']['riskScore']}")
            print(f"CBOM written to {output}")
        return 0
    if args.command == "gate":
        findings = scan_path(args.path, exclude=args.exclude)
        result = evaluate_policy(findings, max_score=args.max_risk)
        if args.output:
            Path(args.output).write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
        print(f"Policy {'passed' if result.allowed else 'failed'}: max risk {result.max_score}")
        for violation in result.violations:
            print(f"- {violation}")
        return 0 if result.allowed else 2
    if args.command == "audit":
        report = run_discovery_audit(args.path, max_score=args.max_risk, exclude=args.exclude)
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(report, indent=2), encoding="utf-8")
        extension = report["x-cryptobom-guard"]
        if args.summary:
            print(json.dumps(build_risk_summary(report), indent=2))
        else:
            print(f"Audited {args.path}: {extension['sourceFindings']} source findings, {extension['binaryFindings']} binary findings")
            print(f"Audit written to {output}")
        return 0 if extension["policy"]["allowed"] else 2
    if args.command == "tls":
        try:
            result = fingerprint_endpoint(args.host, args.port, args.server_name)
        except (OSError, ssl.SSLError) as error:
            parser.error(f"TLS fingerprint failed: {error}")
        serialized = json.dumps(result, indent=2)
        if args.output:
            Path(args.output).write_text(serialized, encoding="utf-8")
        print(serialized)
        return 0
    if args.command == "remediate":
        write_pull_request_payload(args.report, args.output)
        print(f"Dry-run pull-request payload written to {args.output}")
        return 0
    if args.command == "discover":
        services = discover_services(args.path)
        if args.probe:
            services = probe_services(services)
        Path(args.output).write_text(json.dumps({"services": services}, indent=2), encoding="utf-8")
        print(f"Discovered {len(services)} services; report written to {args.output}")
        return 0
    if args.command == "pr-create":
        report = json.loads(Path(args.report).read_text(encoding="utf-8"))
        payload = build_pull_request_payload(report)
        Path(args.output).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        if not args.publish:
            print(f"Dry-run only; payload written to {args.output}. Add --publish to create the remote PR.")
            return 0
        result = publish_pull_request(args.provider, args.repository, payload, os.getenv(args.token_env, ""))
        print(json.dumps(result, indent=2))
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
