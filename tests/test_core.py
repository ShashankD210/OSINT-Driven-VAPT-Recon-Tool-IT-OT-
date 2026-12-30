import unittest
from unittest.mock import Mock, patch

from main import _is_ip, validate_target
from monitor import diff_findings, _snapshot_stem, _write_private_json
from modules import shodan_recon


class TargetValidationTests(unittest.TestCase):
    def test_normalizes_domain(self):
        self.assertEqual(validate_target("Example.COM."), "example.com")

    def test_accepts_ipv4_and_ipv6(self):
        self.assertEqual(validate_target("192.0.2.10"), "192.0.2.10")
        self.assertEqual(validate_target("2001:db8::1"), "2001:db8::1")
        self.assertTrue(_is_ip("2001:db8::1"))

    def test_rejects_urls_paths_cidrs_and_malformed_domains(self):
        for value in ("https://example.com", "example.com/path", "192.0.2.0/24",
                      "-bad.example", "bad..example", "singlelabel", ""):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_target(value)


class MonitoringTests(unittest.TestCase):
    def test_snapshot_names_are_safe_for_ipv6(self):
        self.assertEqual(_snapshot_stem("2001:db8::1"), "2001_db8__1")
        self.assertEqual(_snapshot_stem("example.com"), "example.com")

    def test_private_json_write_is_atomic_and_restricts_permissions(self):
        import json
        import os
        import stat
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "snapshot.json")
            _write_private_json(path, {"sensitive": True})
            with open(path, encoding="utf-8") as stream:
                self.assertEqual(json.load(stream), {"sensitive": True})
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_delta_detects_new_and_removed_assets(self):
        previous = {
            "subdomains": {"subdomains": ["old.example.com"]},
            "shodan": {"it_hosts": [{"ip": "192.0.2.1", "open_ports": [80]}],
                       "ot_hosts": []},
        }
        current = {
            "subdomains": {"subdomains": ["new.example.com"]},
            "shodan": {"it_hosts": [{"ip": "192.0.2.2", "open_ports": [443]}],
                       "ot_hosts": [{"ip": "192.0.2.3", "open_ports": [502]}]},
        }
        delta = diff_findings(previous, current)
        self.assertEqual(delta["new_subdomains"], ["new.example.com"])
        self.assertEqual(delta["removed_subdomains"], ["old.example.com"])
        self.assertEqual(delta["new_it_assets"], ["192.0.2.2:443"])
        self.assertEqual(delta["new_ot_assets"], ["192.0.2.3:502"])


class ShodanClassificationTests(unittest.TestCase):
    @patch("modules.shodan_recon.shodan.Shodan")
    def test_ip_lookup_is_single_query_and_ot_is_filtered(self, shodan_cls):
        api = Mock()
        api.search.return_value = {"matches": [
            {"ip_str": "192.0.2.4", "port": 443, "data": "https"},
            {"ip_str": "192.0.2.4", "port": 502, "data": "modbus"},
        ]}
        shodan_cls.return_value = api
        result = shodan_recon.run_shodan_recon("192.0.2.4", "test-key", is_ip=True)
        api.search.assert_called_once_with("host:192.0.2.4")
        self.assertEqual(len(result["it_hosts"]), 1)
        self.assertEqual(len(result["ot_hosts"]), 1)
        self.assertEqual(result["ot_hosts"][0]["open_ports"], [443, 502])


if __name__ == "__main__":
    unittest.main()
