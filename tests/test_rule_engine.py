import unittest

from src.rule_engine import check_public_access, check_encryption, check_logging
from src.rule_engine import load_rule_catalog, RULE_CHECKS


class TestRuleEngine(unittest.TestCase):

    def test_public_access_enabled(self):
        asset = {"public_access": True}

        result = check_public_access(asset)

        self.assertIs(result, True)

    def test_public_access_disabled(self):
        asset = {"public_access": False}

        result = check_public_access(asset)

        self.assertIs(result, False)

    def test_encryption_disabled(self):
        asset = {"encryption_enabled": False}

        result = check_encryption(asset)

        self.assertIs(result, True)

    def test_encryption_enabled(self):
        asset = {"encryption_enabled": True}

        result = check_encryption(asset)

        self.assertIs(result, False)

    def test_logging_disabled(self):
        asset = {"logging_enabled": False}

        result = check_logging(asset)

        self.assertIs(result, True)

    def test_logging_enabled(self):
        asset = {"logging_enabled": True}

        result = check_logging(asset)

        self.assertIs(result, False)

    def test_load_rule_catalog(self):
        rules = load_rule_catalog()

        self.assertIsInstance(rules, list)

    def test_rule_catalog_count(self):
        rules = load_rule_catalog()

        self.assertEqual(len(rules), 3)

    def test_rule_ids(self):
        rules = load_rule_catalog()

        actual_ids = {rule["rule_id"] for rule in rules}

        expected_ids = {
            "CSPM-001",
            "CSPM-002",
            "CSPM-003"
        }

        self.assertSetEqual(actual_ids, expected_ids)

    def test_rule_mapping(self):
        self.assertIs(
            RULE_CHECKS["CSPM-001"],
            check_public_access
        )

        self.assertIs(
            RULE_CHECKS["CSPM-002"],
            check_encryption
        )

        self.assertIs(
            RULE_CHECKS["CSPM-003"],
            check_logging
        )

    def test_rule_severity(self):
        rules = load_rule_catalog()

        actual_severity = {
            rule["rule_id"]: rule["severity"]
            for rule in rules
        }

        expected_severity = {
            "CSPM-001": "HIGH",
            "CSPM-002": "HIGH",
            "CSPM-003": "MEDIUM"
        }

        self.assertDictEqual(
            actual_severity,
            expected_severity
        )
