import json
import unittest

from unittest.mock import patch, mock_open

from src.rule_engine import load_rule_catalog


class TestRuleCatalog(unittest.TestCase):

    def test_duplicate_rule_ids(self):
        rules = [
            {"rule_id": "CSPM-001"},
            {"rule_id": "CSPM-002"},
            {"rule_id": "CSPM-003"},
            {"rule_id": "CSPM-001"}
        ]

        with patch("src.rule_engine.RULES_FILE") as mock_file:
            mock_file.open = mock_open(
                read_data=json.dumps(rules)
            )

            with self.assertRaisesRegex(
                ValueError, "^Duplicate security rule IDs$"
            ):
                load_rule_catalog()

    def test_unknown_rule_id(self):
        rules = [
            {"rule_id": "CSPM-001"},
            {"rule_id": "CSPM-002"},
            {"rule_id": "CSPM-003"},
            {"rule_id": "CSPM-999"}
        ]

        with patch("src.rule_engine.RULES_FILE") as mock_file:
            mock_file.open = mock_open(
                read_data=json.dumps(rules)
            )

            with self.assertRaisesRegex(
                ValueError, "^Security rule mapping mismatch$"
            ):
                load_rule_catalog()

    def test_missing_rule(self):
        rules = [
            {"rule_id": "CSPM-001"},
            {"rule_id": "CSPM-002"}
        ]

        with patch("src.rule_engine.RULES_FILE") as mock_file:
            mock_file.open = mock_open(
                read_data=json.dumps(rules)
            )

            with self.assertRaisesRegex(
                ValueError, "^Security rule mapping mismatch$"
            ):
                load_rule_catalog()

    def test_empty_rule_catalog(self):
        with patch("src.rule_engine.RULES_FILE") as mock_file:
            mock_file.open = mock_open(read_data="[]")

            with self.assertRaisesRegex(
                ValueError, "^Security rule mapping mismatch$"
            ):
                load_rule_catalog()

    def test_invalid_json(self):
        with patch("src.rule_engine.RULES_FILE") as mock_file:
            mock_file.open = mock_open(
                read_data='{"invalid":'
            )

            with self.assertRaises(json.JSONDecodeError):
                load_rule_catalog()
