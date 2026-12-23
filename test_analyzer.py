import json
import tempfile
import unittest
from pathlib import Path

from analyzer import AnalyzerError, analyze, load_json


class AnalyzerTests(unittest.TestCase):
    def setUp(self):
        self.scan = {
            "target": "127.0.0.1",
            "ip": "127.0.0.1",
            "scanned_at": "2026-12-23T11:46:17+00:00",
            "scanned_count": 1036,
            "open_ports": [
                {"port": 22, "protocol": "tcp"},
                {"port": 8080, "protocol": "tcp"},
                {"port": 65000, "protocol": "tcp"}
            ]
        }
        self.config = {"allowed_ports": [22, 80, 443]}
        self.ports = {
            "22": {
                "service": "SSH", "risk": "medium",
                "description": {"tr": "SSH açıklaması"},
                "fix": {"tr": "SSH çözümü"}
            },
            "8080": {
                "service": "HTTP Alternate", "risk": "high",
                "description": {"tr": "8080 açıklaması"},
                "fix": {"tr": "8080 çözümü"}
            }
        }

    def test_summary_and_allowed_unexpected(self):
        report = analyze(self.scan, self.config, self.ports)
        self.assertEqual(report["summary"], {"open": 3, "allowed": 1, "unexpected": 2})
        self.assertTrue(report["findings"][0]["allowed"])
        self.assertFalse(report["findings"][1]["allowed"])

    def test_allowed_port_keeps_database_risk(self):
        report = analyze(self.scan, self.config, self.ports)
        self.assertEqual(report["findings"][0]["risk"], "medium")

    def test_unknown_port_defaults(self):
        report = analyze(self.scan, self.config, self.ports)
        unknown = report["findings"][2]
        self.assertEqual(unknown["service"], "unknown")
        self.assertEqual(unknown["risk"], "medium")
        self.assertEqual(unknown["description"], {})
        self.assertEqual(unknown["fix"], {})

    def test_duplicate_ports_count_once(self):
        scan = dict(self.scan)
        scan["open_ports"] = [{"port": 22}, {"port": 22}]
        report = analyze(scan, self.config, self.ports)
        self.assertEqual(report["summary"], {"open": 1, "allowed": 1, "unexpected": 0})

    def test_missing_scan_field_rejected(self):
        scan = {"target": "localhost", "open_ports": []}
        with self.assertRaises(AnalyzerError):
            analyze(scan, self.config, self.ports)

    def test_invalid_config_rejected(self):
        with self.assertRaises(AnalyzerError):
            analyze(self.scan, {"allowed_ports": ["22"]}, self.ports)

    def test_invalid_risk_rejected(self):
        bad_ports = dict(self.ports)
        bad_ports["22"] = dict(self.ports["22"], risk="critical")
        with self.assertRaises(AnalyzerError):
            analyze(self.scan, self.config, bad_ports)

    def test_load_json_reports_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(AnalyzerError):
                load_json(Path(tmp) / "missing.json", "test.json")

    def test_load_json_reports_malformed_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "broken.json"
            path.write_text("{broken", encoding="utf-8")
            with self.assertRaises(AnalyzerError):
                load_json(path, "broken.json")


if __name__ == "__main__":
    unittest.main()
