# CryptoBOM-Guard

CryptoBOM-Guard is a source scanner for cryptographic inventory and post-quantum readiness. It detects common cryptographic primitives, assigns a basic risk score, and emits a CycloneDX-compatible CBOM report.

## Starter scope

- Python, Java, Go, C, and C++ source scanning
- Detection of RSA, ECC, SHA-1, MD5, DES, 3DES, AES, and legacy TLS references
- Basic quantum-exposure scoring
- JSON CBOM output and remediation guidance

## Quick start

```powershell
cd cryptobom-guard
python -m scanner.cli scan examples --output reports/cbom.json
python -m unittest discover -s tests -v
```

The scanner is intentionally conservative: a finding is evidence for review, not proof that an algorithm is used at runtime.
