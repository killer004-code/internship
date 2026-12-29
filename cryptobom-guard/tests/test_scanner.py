import json, tempfile, unittest
from pathlib import Path
from scanner.engine import scan_path
from scanner.cbom import build_cbom
from scanner.binary import scan_binary_path
from scanner.policy import evaluate_policy
from scanner.remediation import build_remediation_plan
from scanner.inventory import discover_deployment_assets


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


if __name__ == "__main__":
    unittest.main()
