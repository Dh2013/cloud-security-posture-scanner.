import unittest

from src.asset_loader import validate_assets


class TestAssetLoader(unittest.TestCase):

    def test_empty_inventory(self):
        with self.assertRaises(ValueError):
            validate_assets([])
    def test_invalid_inventory_type(self):
        with self.assertRaises(ValueError):
            validate_assets({})

    def test_invalid_asset_type(self):
        with self.assertRaises(ValueError):
            validate_assets([123])

    def test_empty_asset(self):
        with self.assertRaisesRegex(ValueError, r"^Asset is missing required fields$"):
            validate_assets([{}])

    def test_missing_required_fields(self):
        with self.assertRaisesRegex(ValueError, r"^Asset is missing required fields$"):
            validate_assets([{"asset_id": "RES-001"}])

    def setUp(self):
        self.asset = {
            "asset_id": "TEST-001",
            "name": "test-storage",
            "provider": "AWS",
            "resource_type": "object_storage",
            "public_access": False,
            "encryption_enabled": True,
            "logging_enabled": True
        }

    def test_invalid_public_access(self):
        self.asset["public_access"] = 1

        with self.assertRaisesRegex(
            ValueError, r"^public_access must be a boolean$"
        ):
            validate_assets([self.asset])

    def test_invalid_encryption(self):
        self.asset["encryption_enabled"] = "false"

        with self.assertRaisesRegex(
            ValueError, r"^encryption_enabled must be a boolean$"
        ):
            validate_assets([self.asset])

    def test_invalid_logging(self):
        self.asset["logging_enabled"] = None

        with self.assertRaisesRegex(
            ValueError, r"^logging_enabled must be a boolean$"
        ):
            validate_assets([self.asset])

    def test_empty_name(self):
        self.asset["name"] = ""

        with self.assertRaisesRegex(
            ValueError, r"^name must be a non-empty string$"
        ):
            validate_assets([self.asset])

    def test_whitespace_name(self):
        self.asset["name"] = "   "

        with self.assertRaisesRegex(
            ValueError, r"^name must be a non-empty string$"
        ):
            validate_assets([self.asset])

    def test_invalid_asset_id(self):
        self.asset["asset_id"] = 123

        with self.assertRaisesRegex(
            ValueError, r"^asset_id must be a non-empty string$"
        ):
            validate_assets([self.asset])

    def test_unsupported_provider(self):
        self.asset["provider"] = "Unknown"

        with self.assertRaisesRegex(
            ValueError, r"^Unsupported cloud provider$"
        ):
            validate_assets([self.asset])

    def test_unsupported_resource_type(self):
        self.asset["resource_type"] = "unknown"

        with self.assertRaisesRegex(
            ValueError, r"^Unsupported resource type$"
        ):
            validate_assets([self.asset])

    def test_duplicate_asset_id(self):
        duplicate_asset = self.asset.copy()

        with self.assertRaisesRegex(
            ValueError, r"^Duplicate asset ID: TEST-001$"
        ):
            validate_assets([self.asset, duplicate_asset])

    def test_valid_asset(self):
        expected = [self.asset.copy()]
        result = validate_assets([self.asset])

        self.assertEqual(result, expected)

    def test_multiple_valid_assets(self):
        second_asset = self.asset.copy()
        second_asset["asset_id"] = "TEST-002"

        expected = [self.asset.copy(), second_asset.copy()]
        result = validate_assets([self.asset, second_asset])

        self.assertEqual(len(result), 2)
        self.assertEqual(result, expected)
