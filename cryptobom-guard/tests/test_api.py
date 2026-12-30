import tempfile
import unittest
import asyncio
from pathlib import Path

try:
    import httpx
    from api import main
    app = main.app
    FASTAPI_AVAILABLE = True
except ImportError:
    FASTAPI_AVAILABLE = False


@unittest.skipUnless(FASTAPI_AVAILABLE, "Install API dependencies with pip install -r requirements.txt")
class ApiTests(unittest.TestCase):
    def request(self, method, path, **kwargs):
        async def send():
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                return await client.request(method, path, **kwargs)
        return asyncio.run(send())

    def test_health(self):
        response = self.request("GET", "/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "ok")

    def test_create_list_and_get_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "service.py"
            source.write_text("import hashlib\nhashlib.md5(data)\n", encoding="utf-8")
            original_report_dir = main.REPORT_DIR
            with tempfile.TemporaryDirectory() as report_directory:
                main.REPORT_DIR = Path(report_directory)
                response = self.request("POST", "/v1/scans", json={"path": directory, "asset": "test-service"})
                self.assertEqual(response.status_code, 201)
                scan_id = response.json()["scanId"]
                self.assertEqual(response.json()["findings"], 1)
                self.assertEqual(self.request("GET", f"/v1/scans/{scan_id}").status_code, 200)
                summary = self.request("GET", f"/v1/scans/{scan_id}/summary")
                self.assertEqual(summary.status_code, 200)
                self.assertEqual(summary.json()["totalFindings"], 1)
                self.assertEqual(summary.json()["severityCounts"]["critical"], 1)
                self.assertEqual(summary.json()["quantumVulnerable"], 0)
                listed = self.request("GET", "/v1/scans").json()["scans"]
                self.assertEqual(listed[0]["asset"], "test-service")
            main.REPORT_DIR = original_report_dir

    def test_create_scan_rejects_missing_path(self):
        response = self.request("POST", "/v1/scans", json={"path": "does-not-exist"})
        self.assertEqual(response.status_code, 404)

    def test_create_audit_includes_policy_and_inventory(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as report_directory:
            root = Path(directory)
            (root / "Dockerfile").write_text("FROM python:3.12\n", encoding="utf-8")
            (root / "deployment.yaml").write_text("kind: Deployment\n", encoding="utf-8")
            original_report_dir = main.REPORT_DIR
            try:
                main.REPORT_DIR = Path(report_directory)
                response = self.request("POST", "/v1/audits", json={"path": directory, "max_risk": 70})
            finally:
                main.REPORT_DIR = original_report_dir
            self.assertEqual(response.status_code, 201)
            self.assertIn("policy", response.json())

    def test_tls_validation_rejects_invalid_port(self):
        response = self.request("POST", "/v1/tls/fingerprint", json={"host": "localhost", "port": 0})
        self.assertEqual(response.status_code, 422)
