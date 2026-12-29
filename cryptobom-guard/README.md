# CryptoBOM-Guard

CryptoBOM-Guard is an early-stage cryptographic inventory and post-quantum readiness engine. The first slice scans source files for cryptographic primitives, scores exposure, and emits a CycloneDX-compatible CBOM artifact.

## Quick start

```powershell
cd cryptobom-guard
python -m scanner.cli scan examples --output reports/cbom.json
python -m unittest discover -s tests -v
```

The scanner is intentionally conservative. A finding is evidence for review, not proof that an algorithm is actually used at runtime.

## API and dashboard

Install the API dependencies and start the service:

```powershell
pip install -r requirements.txt
uvicorn api.main:app --reload
```

The API is available at `http://127.0.0.1:8000`, with interactive documentation at `/docs`.
To use the dashboard, serve the `dashboard` directory separately:

```powershell
python -m http.server 5173 --directory dashboard
```

Then open `http://127.0.0.1:5173` and scan a path visible to the API process.

## Discovery audit and policy gate

Run source and binary discovery together:

```powershell
python -m scanner.cli audit examples --output reports/audit.json
```

Use the policy gate in CI/CD. It returns exit code `2` when the maximum risk or a blocked severity violates policy:

```powershell
python -m scanner.cli gate examples --max-risk 70
```

The audit also includes a grouped Markdown remediation plan. Binary discovery is intentionally conservative and uses signatures/strings as evidence for review; it does not claim runtime usage.

Fingerprint a reachable TLS endpoint or generate a dry-run remediation payload:

```powershell
python -m scanner.cli tls example.com --output reports/tls.json
python -m scanner.cli remediate reports/cbom.json --output reports/remediation-pr.json
```

The API also exposes `POST /v1/audits` and `POST /v1/tls/fingerprint` for these workflows. The remediation command generates a reviewable payload; it never creates a remote pull request without an explicit integration layer and credentials.

## Test coverage

The test suite covers legacy algorithm detection, CBOM generation and content hashing, API health, scan creation, report retrieval, scan listing, and invalid paths.

## Current capabilities

- Python, Java, Go, C, and C++ source scanning
- Detection of RSA, ECC, SHA-1, MD5, DES, 3DES, AES, and TLS cipher references
- Basic quantum-exposure scoring
- CycloneDX CBOM JSON generation
- Remediation guidance for legacy public-key cryptography

## Roadmap status

- Done: source scanner, basic risk scoring, CycloneDX CBOM, API, dashboard, binary signature discovery, audit orchestration, remediation plan, and CI policy gate.
- Next: Rust Tree-sitter AST and ELF scanner. The Rust toolchain is not installed in the current workspace, so this remains an unbuilt integration.
- Next: Go passive TLS fingerprinting service for ClientHello/ServerHello and X.509 metadata. The Go toolchain is not installed in the current workspace, so this remains an unbuilt integration.
- Next: container/Kubernetes inventory and live multi-service discovery.
- Next: GitHub/GitLab remediation PR automation, which requires explicit repository credentials and review controls.
- Next: React/D3 dependency graph and enterprise readiness score.
