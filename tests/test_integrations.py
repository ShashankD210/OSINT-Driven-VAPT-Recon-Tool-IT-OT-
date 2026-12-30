import os
import tempfile
import unittest
from unittest.mock import Mock, patch

from modules import asset_analysis, vuln_correlation, censys_recon, wayback_recon
from modules import secure_reports, http_client, export


class CorrelationTests(unittest.TestCase):
    def test_protocol_alone_never_produces_cve(self):
        self.assertEqual(vuln_correlation.correlate(protocol="Modbus"), [])

    def test_requires_vendor_product_and_affected_version(self):
        self.assertEqual(vuln_correlation.correlate("Phoenix Contact PCWorx", "2.0"), [])
        found = vuln_correlation.correlate("Phoenix Contact PCWorx", "1.5")
        self.assertEqual([v["cve"] for v in found], ["CVE-2019-12815"])
        self.assertEqual(found[0]["matched_via"], "vendor_product_version_firmware")
        firmware_match = vuln_correlation.correlate("Phoenix Contact PCWorx", firmware="Firmware 1.5.2")
        self.assertEqual(len(firmware_match), 1)


class AssetAnalysisTests(unittest.TestCase):
    def test_merges_shodan_and_censys_by_ip(self):
        findings = {"shodan": {"it_hosts": [{"ip": "192.0.2.1", "open_ports": [443], "hostnames": ["a.test"]}],
                               "ot_hosts": []},
                    "censys": {"hosts": [{"ip": "192.0.2.1", "open_ports": [443, 502], "services": []}]}}
        merged = asset_analysis.merge_assets(findings)
        self.assertEqual(len(merged), 1)
        self.assertEqual(merged[0]["sources"], ["Censys", "Shodan"])
        self.assertEqual(merged[0]["open_ports"], [443, 502])

    def test_risk_score_explains_reasons(self):
        scored = asset_analysis.score_assets({"shodan": {"it_hosts": [],
            "ot_hosts": [{"ip": "192.0.2.2", "open_ports": [502], "banners": []}]}})
        self.assertGreaterEqual(scored[0]["risk_score"], 55)
        self.assertTrue(scored[0]["risk_reasons"])


class ResilienceTests(unittest.TestCase):
    @patch("modules.censys_recon.get")
    def test_censys_normalizes_mocked_response(self, mocked_get):
        response = Mock()
        response.json.return_value = {"result": {"hits": [{"ip": "192.0.2.3",
            "services": [{"port": 502, "service_name": "MODBUS"}]}]}}
        mocked_get.return_value = response
        result = censys_recon.run_censys_recon("example.com", "id", "secret")
        self.assertEqual(result["hosts"][0]["services"][0]["ics_protocol"], "Modbus/TCP")

    @patch("modules.wayback_recon.get")
    def test_wayback_handles_mocked_cdx(self, mocked_get):
        response = Mock()
        response.json.return_value = [["original", "timestamp", "statuscode", "mimetype"],
            ["https://example.com/admin", "20240101000000", "200", "text/html"]]
        mocked_get.return_value = response
        result = wayback_recon.get_historical_urls("example.com")
        self.assertEqual(result["count"], 1)
        self.assertEqual(len(result["flagged_sensitive_paths"]), 1)

    @patch("modules.http_client._SESSION.get")
    def test_http_client_caches_successful_get(self, mocked_get):
        http_client.clear_cache()
        response = Mock(status_code=200)
        mocked_get.return_value = response
        http_client.get("https://unit.test/resource", cache_ttl=60, min_interval=0)
        http_client.get("https://unit.test/resource", cache_ttl=60, min_interval=0)
        mocked_get.assert_called_once()


class CsvSafetyTests(unittest.TestCase):
    def test_untrusted_cells_are_neutralized_for_spreadsheets(self):
        import csv
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "assets.csv")
            findings = {"target": "example.com", "shodan": {
                "it_hosts": [{"ip": "192.0.2.10", "hostnames": ["@SUM(1,2)"],
                              "open_ports": [443], "org": "  =HYPERLINK(\\\"https://evil.test\\")"}],
                "ot_hosts": []}}
            export.export_csv(findings, path)
            with open(path, newline="", encoding="utf-8") as stream:
                row = next(csv.DictReader(stream))
            self.assertEqual(row["hostnames"], "'@SUM(1,2)")
            self.assertTrue(row["org"].startswith("'  ="))


class SecureReportTests(unittest.TestCase):
    def test_encryption_key_is_validated_before_report_generation(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "OSINT_REPORT_KEY must be set"):
                secure_reports.validate_encryption_key()
        with patch.dict(os.environ, {"OSINT_REPORT_KEY": "not-a-valid-key"}):
            with self.assertRaisesRegex(ValueError, "base64-encoded 32-byte"):
                secure_reports.validate_encryption_key()

    def test_encrypts_report_and_removes_plaintext(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        import base64
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "report.json")
            with open(path, "wb") as stream:
                stream.write(b"private report")
            key = base64.b64encode(b"k" * 32).decode()
            with patch.dict(os.environ, {"OSINT_REPORT_KEY": key}):
                encrypted = secure_reports.protect_report(path, enabled=True)
            self.assertFalse(os.path.exists(path))
            with open(encrypted, "rb") as stream:
                payload = stream.read()
            nonce = payload[len(secure_reports.MAGIC):len(secure_reports.MAGIC)+12]
            clear = AESGCM(b"k" * 32).decrypt(nonce, payload[len(secure_reports.MAGIC)+12:], b"report.json")
            self.assertEqual(clear, b"private report")


if __name__ == "__main__":
    unittest.main()
