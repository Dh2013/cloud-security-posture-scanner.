import csv
import json
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from src.report_generator import write_json_report, write_csv_report, csv_safe_text


class TestReportGenerator(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.reports_dir = Path(self.temp_dir.name) / "reports"

        self.patcher = patch(
            "src.report_generator.REPORTS_DIR",
            self.reports_dir
        )

        self.patcher.start()
        self.addCleanup(self.patcher.stop)

        self.findings = [
            {
                "asset_id": "TEST-001",
                "provider": "AWS",
                "rule_id": "CSPM-001",
                "title": "Public Access Enabled",
                "severity": "HIGH",
                "remediation": "Restrict public access."
            }
        ]

    def test_json_report_created(self):
        report_path = write_json_report(
            self.findings, 1, 3
        )

        self.assertTrue(report_path.is_file())

        self.assertEqual(
            report_path,
            self.reports_dir / "security-report.json"
        )

    def test_json_valid_format(self):
        report_path = write_json_report(self.findings, 1, 3)

        content = report_path.read_text(encoding="utf-8")
        report = json.loads(content)

        self.assertIsInstance(report, dict)

        self.assertSetEqual(
            set(report),
            {"summary", "findings"}
        )

        self.assertIsInstance(report["summary"], dict)
        self.assertIsInstance(report["findings"], list)

    def test_json_summary(self):
        report_path = write_json_report(self.findings, 1, 3)

        content = report_path.read_text(encoding="utf-8")
        report = json.loads(content)

        expected_summary = {
            "total_assets": 1,
            "total_rules": 3,
            "total_checks": 3,
            "passed_checks": 2,
            "total_findings": 1
        }

        self.assertDictEqual(
            report["summary"],
            expected_summary
        )

    def test_json_findings(self):
        expected_findings = [
            finding.copy() for finding in self.findings
        ]

        report_path = write_json_report(self.findings, 1, 3)

        content = report_path.read_text(encoding="utf-8")
        report = json.loads(content)

        self.assertEqual(
            report["findings"],
            expected_findings
        )

        self.assertEqual(
            self.findings,
            expected_findings
        )

    def test_json_empty_findings(self):
        report_path = write_json_report([], 1, 3)

        content = report_path.read_text(encoding="utf-8")
        report = json.loads(content)

        expected_summary = {
            "total_assets": 1,
            "total_rules": 3,
            "total_checks": 3,
            "passed_checks": 3,
            "total_findings": 0
        }

        self.assertDictEqual(
            report["summary"],
            expected_summary
        )

        self.assertEqual(report["findings"], [])

    def test_csv_report_created(self):
        report_path = write_csv_report(self.findings)

        self.assertTrue(report_path.is_file())

        self.assertEqual(
            report_path,
            self.reports_dir / "security-report.csv"
        )

    def test_csv_headers(self):
        report_path = write_csv_report(self.findings)

        with report_path.open(
            "r", encoding="utf-8", newline=""
        ) as file:
            reader = csv.reader(file)
            headers = next(reader)

        expected_headers = [
            "asset_id",
            "provider",
            "rule_id",
            "title",
            "severity",
            "remediation"
        ]

        self.assertEqual(headers, expected_headers)

    def test_csv_findings(self):
        expected_findings = [
            finding.copy() for finding in self.findings
        ]

        report_path = write_csv_report(self.findings)

        with report_path.open(
            "r", encoding="utf-8", newline=""
        ) as file:
            reader = csv.DictReader(file)
            rows = list(reader)

        self.assertEqual(rows, expected_findings)

        self.assertEqual(self.findings, expected_findings)

    def test_csv_empty_findings(self):
        report_path = write_csv_report([])

        self.assertTrue(report_path.is_file())

        with report_path.open(
            "r", encoding="utf-8", newline=""
        ) as file:
            reader = csv.DictReader(file)
            headers = reader.fieldnames
            rows = list(reader)

        expected_headers = [
            "asset_id",
            "provider",
            "rule_id",
            "title",
            "severity",
            "remediation"
        ]

        self.assertEqual(headers, expected_headers)
        self.assertEqual(rows, [])

    def test_csv_safe_text_valid(self):
        valid_values = [
            "AWS",
            "RES-001",
            "Public Access Enabled",
            "Enable encryption.",
            "Cloud Security"
        ]

        for value in valid_values:
            with self.subTest(value=value):
                result = csv_safe_text(value)

                self.assertEqual(result, value)

    def test_csv_rejects_non_string(self):
        invalid_values = [
            123,
            3.14,
            True,
            False,
            None,
            [],
            {}
        ]

        for value in invalid_values:
            with self.subTest(value=value):
                with self.assertRaisesRegex(
                    ValueError,
                    r"^CSV fields must be strings$"
                ):
                    csv_safe_text(value)

    def test_csv_rejects_formulas(self):
        formula_values = [
            "=1+1",
            "+1+1",
            "-1+1",
            "@SUM(1,2)",
            "   =1+1"
        ]

        for value in formula_values:
            with self.subTest(value=value):
                with self.assertRaisesRegex(
                    ValueError,
                    r"^Potential CSV formula detected$"
                ):
                    csv_safe_text(value)

    def test_csv_rejects_control_characters(self):
        control_values = [
            "AWS\tStorage",
            "Cloud\nSecurity",
            "Azure\rStorage",
            "GCP\r\nStorage",
            "\tCloud",
            "Storage\n"
        ]

        for value in control_values:
            with self.subTest(value=value):
                with self.assertRaisesRegex(
                    ValueError,
                    r"^Unexpected control character$"
                ):
                    csv_safe_text(value)

    def test_csv_rejects_unicode_formulas(self):
        unicode_values = [
            "\uff1d1+1",
            "\uff0b1+1",
            "\uff0d1+1",
            "\uff20SUM(1,2)",
            "   \uff1d1+1"
        ]

        for value in unicode_values:
            with self.subTest(value=value):
                with self.assertRaisesRegex(
                    ValueError,
                    r"^Potential CSV formula detected$"
                ):
                    csv_safe_text(value)

    def test_csv_rejects_unsafe_findings_before_writing(self):
        valid_finding = self.findings[0].copy()

        unsafe_finding = self.findings[0].copy()
        unsafe_finding["asset_id"] = "TEST-002"
        unsafe_finding["title"] = "=1+1"

        findings = [valid_finding, unsafe_finding]
        expected_findings = [
            finding.copy() for finding in findings
        ]

        report_path = self.reports_dir / "security-report.csv"

        self.assertFalse(report_path.exists())

        with self.assertRaisesRegex(
            ValueError,
            r"^Potential CSV formula detected$"
        ):
            write_csv_report(findings)

        self.assertFalse(report_path.exists())
        self.assertEqual(findings, expected_findings)

    def test_csv_preserves_existing_report_on_validation_error(self):
        report_path = write_csv_report(self.findings)

        self.assertTrue(report_path.is_file())

        original_content = report_path.read_bytes()
        self.assertTrue(original_content)

        unsafe_finding = self.findings[0].copy()
        unsafe_finding["asset_id"] = "TEST-002"
        unsafe_finding["title"] = "=1+1"

        with self.assertRaisesRegex(
            ValueError,
            r"^Potential CSV formula detected$"
        ):
            write_csv_report([unsafe_finding])

        self.assertTrue(report_path.is_file())

        current_content = report_path.read_bytes()

        self.assertEqual(current_content, original_content)
