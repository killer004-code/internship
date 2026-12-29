# CryptoBOM-Guard roadmap

This roadmap follows the internship plan while keeping each milestone independently testable.

| Milestone | Status | Deliverable |
|---|---|---|
| Week 1 source inventory | Done | Python source scanner, algorithm rules, CBOM output, API, and dashboard |
| Week 1 binary discovery | Done in conservative form | Binary signature/string evidence scanner and combined audit command |
| Week 1 TLS fingerprinting | Blocked pending Go toolchain | Passive ClientHello/ServerHello and X.509 metadata service |
| Week 2 binary signature engine | In progress | Current Python signature engine; Rust ELF implementation is next |
| Week 2 CBOM normalization | Done | CycloneDX 1.6-compatible report with CryptoBOM-Guard findings |
| Mid-project discovery audit | Done for source/binary inputs | Combined audit report, policy result, and remediation plan |
| Week 3 quantum risk scoring | Done at baseline | Rule-based risk and quantum-vulnerability scoring |
| Week 3 auto-remediation | Local plan done | Grouped remediation Markdown; PR automation requires credentials and review controls |
| Week 4 CI/CD policy gate | Done | CLI gate plus GitHub Actions workflow |
| Week 4 dashboard refinement | Baseline done | Dependency-free dashboard; React/D3 graph remains next |

## Verification

Run from the `cryptobom-guard` directory:

```powershell
python -m unittest discover -s tests -v
python -m scanner.cli audit examples --output reports/audit.json
```

The scanner treats matches as evidence for review. It does not infer runtime use from source text or binary strings alone.
