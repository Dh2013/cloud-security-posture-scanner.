import unittest

from src.asset_loader import load_assets
from src.rule_engine import load_rule_catalog
from src.scanner import scan_assets


class TestScannerIntegration(unittest.TestCase):

    def setUp(self):
        self.assets = load_assets()
        self.rules = load_rule_catalog()
        self.findings = scan_assets(self.assets, self.rules)

    def test_scan_returns_list(self):
        self.assertIsInstance(self.findings, list)

    def test_total_findings(self):
        self.assertEqual(len(self.findings), 4)

    def test_secure_asset(self):
        asset_ids = [
            asset["asset_id"] for asset in self.assets
        ]

        self.assertIn("RES-001", asset_ids)

        findings = [
            finding for finding in self.findings
            if finding["asset_id"] == "RES-001"
        ]

        self.assertEqual(findings, [])

    def test_insecure_asset(self):
        asset_ids = [
            asset["asset_id"] for asset in self.assets
        ]

        self.assertIn("RES-002", asset_ids)

        rule_ids = [
            finding["rule_id"] for finding in self.findings
            if finding["asset_id"] == "RES-002"
        ]

        expected_rules = [
            "CSPM-001",
            "CSPM-002",
            "CSPM-003"
        ]

        self.assertCountEqual(rule_ids, expected_rules)

    def test_partial_compliance(self):
        asset_ids = [
            asset["asset_id"] for asset in self.assets
        ]

        self.assertIn("RES-003", asset_ids)

        rule_ids = [
            finding["rule_id"] for finding in self.findings
            if finding["asset_id"] == "RES-003"
        ]

        self.assertEqual(rule_ids, ["CSPM-003"])

    def test_high_severity(self):
        high_findings = [
            finding for finding in self.findings
            if finding["severity"] == "HIGH"
        ]

        self.assertEqual(len(high_findings), 2)

        rule_ids = [
            finding["rule_id"]
            for finding in high_findings
        ]

        self.assertCountEqual(
            rule_ids,
            ["CSPM-001", "CSPM-002"]
        )

    def test_medium_severity(self):
        medium_findings = [
            finding for finding in self.findings
            if finding["severity"] == "MEDIUM"
        ]

        self.assertEqual(len(medium_findings), 2)

        asset_ids = [
            finding["asset_id"]
            for finding in medium_findings
        ]

        self.assertCountEqual(
            asset_ids,
            ["RES-002", "RES-003"]
        )

        for finding in medium_findings:
            self.assertEqual(
                finding["rule_id"],
                "CSPM-003"
            )

    def test_finding_structure(self):
        expected_fields = {
            "asset_id",
            "provider",
            "rule_id",
            "title",
            "severity",
            "remediation"
        }

        self.assertTrue(self.findings)

        for finding in self.findings:
            self.assertIsInstance(finding, dict)

            self.assertSetEqual(
                set(finding.keys()),
                expected_fields
            )

            for field in expected_fields:
                self.assertIsInstance(
                    finding[field],
                    str
                )

                self.assertTrue(
                    finding[field].strip(),
                    f"{field} must not be empty"
                )
