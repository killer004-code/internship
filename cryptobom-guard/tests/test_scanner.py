import io, json, tempfile, unittest
from contextlib import redirect_stdout
from pathlib import Path
from scanner import cli
from scanner.engine import scan_path
from scanner.cbom import build_cbom
from scanner.binary import scan_binary_path
from scanner.policy import evaluate_policy
from scanner.remediation import build_remediation_plan
from scanner.inventory import discover_deployment_assets
from scanner.reporting import build_risk_summary, classify_risk_level, compute_quantum_readiness


class ScannerTests(unittest.TestCase):
    def test_detects_legacy_algorithms(self):
        findings = scan_path("examples")
        algorithms = {item.algorithm for item in findings}
        self.assertIn("SHA-1", algorithms)
        self.assertIn("MD5", algorithms)
        self.assertIn("3DES", algorithms)

    def test_cbom_contains_findings(self):
        report = build_cbom("examples", scan_path("examples"))
        self.assertEqual(report["bomFormat"], "CycloneDX")
        self.assertGreater(len(report["x-cryptobom-guard"]["findings"]), 0)

    def test_cbom_hash_changes_when_source_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "sample.py"
            source.write_text("hashlib.md5(data)\n", encoding="utf-8")
            first = build_cbom(directory, scan_path(directory))
            source.write_text("hashlib.sha256(data)\n", encoding="utf-8")
            second = build_cbom(directory, scan_path(directory))
            self.assertNotEqual(first["serialNumber"], second["serialNumber"])

    def test_missing_scan_path_is_rejected(self):
        with self.assertRaises(FileNotFoundError):
            scan_path("does-not-exist")

    def test_binary_signature_scan_and_policy_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "service.bin"
            binary.write_bytes(b"\x00ELF\x00 RSA SHA-1 MD5")
            findings = scan_binary_path(directory)
            algorithms = {item.algorithm for item in findings}
            self.assertIn("RSA", algorithms)
            self.assertIn("MD5", algorithms)
            result = evaluate_policy(findings, max_score=70)
            self.assertFalse(result.allowed)

    def test_remediation_plan_is_grouped(self):
        findings = scan_path("examples")
        plan = build_remediation_plan(findings)
        self.assertIn("CryptoBOM-Guard remediation plan", plan)
        self.assertIn("MD5", plan)

    def test_deployment_inventory_finds_container_and_kubernetes_assets(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "Dockerfile").write_text("FROM python:3.12\n", encoding="utf-8")
            (root / "deployment.yaml").write_text("apiVersion: apps/v1\nkind: Deployment\n", encoding="utf-8")
            inventory = discover_deployment_assets(directory)
            self.assertEqual(len(inventory["containers"]), 1)
            self.assertEqual(len(inventory["kubernetes"]), 1)

    def test_detects_weak_modes_legacy_ciphers_and_asymmetric(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "legacy.py"
            source.write_text(
                "cipher = AES.new(key, AES.MODE_ECB)\n"
                "stream = ARC4.new(key)\n"
                "key = dsa.generate_private_key(key_size=1024)\n"
                "params = dh.generate_parameters(generator=2, key_size=1024)\n",
                encoding="utf-8",
            )
            findings = scan_path(directory)
            by_algo = {item.algorithm: item for item in findings}
            self.assertIn("AES-ECB", by_algo)
            self.assertEqual(by_algo["AES-ECB"].severity, "high")
            self.assertIn("RC4", by_algo)
            self.assertEqual(by_algo["RC4"].severity, "critical")
            self.assertIn("DSA", by_algo)
            self.assertTrue(by_algo["DSA"].quantum_vulnerable)
            self.assertIn("DH", by_algo)
            self.assertTrue(by_algo["DH"].quantum_vulnerable)

    def test_detects_pqc_primitives_without_false_dsa_match(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "pqc_config.yaml"
            source.write_text(
                "kem: ML-KEM-768\n"
                "signature: ML-DSA-65\n"
                "backup_sig: SLH-DSA\n",
                encoding="utf-8",
            )
            findings = scan_path(directory)
            by_algo = {item.algorithm: item for item in findings}
            self.assertIn("ML-KEM", by_algo)
            self.assertIn("ML-DSA", by_algo)
            self.assertIn("SLH-DSA", by_algo)
            self.assertNotIn("DSA", by_algo)
            for name in ("ML-KEM", "ML-DSA", "SLH-DSA"):
                self.assertEqual(by_algo[name].category, "pqc")
                self.assertFalse(by_algo[name].quantum_vulnerable)
                self.assertEqual(by_algo[name].risk_score, 10)

    def test_risk_summary_computes_quantum_readiness_and_breakdowns(self):
        self.assertEqual(classify_risk_level(0), "none")
        self.assertEqual(classify_risk_level(95), "critical")
        self.assertEqual(compute_quantum_readiness([]), 100)

        with tempfile.TemporaryDirectory() as directory:
            pqc_file = Path(directory) / "pqc.yaml"
            pqc_file.write_text("kem: ML-KEM-768\nsig: ML-DSA-65\n", encoding="utf-8")
            pqc_report = build_cbom(directory, scan_path(directory))
            pqc_summary = build_risk_summary(pqc_report)
            self.assertEqual(pqc_summary["riskLevel"], "low")
            self.assertEqual(pqc_summary["quantumReadinessScore"], 100)
            self.assertEqual(pqc_summary["pqcAdopted"], 2)
            self.assertEqual(pqc_summary["categoryCounts"].get("pqc"), 2)

        report = build_cbom("examples", scan_path("examples"))
        summary = build_risk_summary(report)
        self.assertIn(summary["riskLevel"], {"high", "critical"})
        self.assertLess(summary["quantumReadinessScore"], 100)
        self.assertGreater(summary["averageRiskScore"], 0)
        self.assertIn("MD5", summary["algorithmCounts"])
        self.assertEqual(sum(summary["severityCounts"].values()), summary["totalFindings"])

    def test_cbom_includes_quantum_readiness_and_severity_breakdown(self):
        report = build_cbom("examples", scan_path("examples"))
        ext = report["x-cryptobom-guard"]
        self.assertIn("riskLevel", ext)
        self.assertIn("quantumReadinessScore", ext)
        self.assertIn("severityCounts", ext)
        self.assertIn("categoryCounts", ext)
        self.assertIn("algorithmCounts", ext)
        prop_names = {prop["name"] for prop in report["properties"]}
        self.assertIn("cryptobom:quantumReadinessScore", prop_names)
        self.assertIn("cryptobom:riskLevel", prop_names)

    def test_scan_path_respects_exclude_patterns_and_default_ignores(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("hashlib.md5(b'x')\n", encoding="utf-8")
            (root / "vendor").mkdir()
            (root / "vendor" / "legacy.py").write_text("DES.new(key)\n", encoding="utf-8")
            (root / "node_modules").mkdir()
            (root / "node_modules" / "lib.js").write_text("RSA.generate(1024)\n", encoding="utf-8")
            (root / "mock_crypto.py").write_text("hashlib.sha1(b'x')\n", encoding="utf-8")

            default_algos = {item.algorithm for item in scan_path(directory)}
            self.assertIn("MD5", default_algos)
            self.assertIn("DES", default_algos)
            self.assertNotIn("RSA-1024", default_algos)

            filtered_algos = {item.algorithm for item in scan_path(directory, exclude=["vendor/*", "*mock*"])}
            self.assertEqual(filtered_algos, {"MD5"})

    def test_cli_scan_supports_exclude_and_summary_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "app.py").write_text("hashlib.md5(b'x')\n", encoding="utf-8")
            (root / "ignored").mkdir()
            (root / "ignored" / "old.py").write_text("DES.new(key)\n", encoding="utf-8")
            output_file = root / "cbom.json"

            buf = io.StringIO()
            with redirect_stdout(buf):
                code = cli.main(["scan", str(root), "--exclude", "ignored/*", "--output", str(output_file), "--summary"])

            self.assertEqual(code, 0)
            self.assertTrue(output_file.exists())
            summary = json.loads(buf.getvalue())
            self.assertEqual(summary["totalFindings"], 1)
            self.assertIn("MD5", summary["algorithmCounts"])
            self.assertNotIn("DES", summary["algorithmCounts"])
            self.assertIn("quantumReadinessScore", summary)


if __name__ == "__main__":
    unittest.main()
