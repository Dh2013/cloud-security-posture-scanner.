import json
from pathlib import Path

ASSET_FILE = Path(__file__).resolve().parents[1] / "data" / "cloud-assets.json"

REQUIRED_FIELDS = {
    "asset_id",
    "name",
    "provider",
    "resource_type",
    "public_access",
    "encryption_enabled",
    "logging_enabled"
}

BOOLEAN_FIELDS = (
    "public_access",
    "encryption_enabled",
    "logging_enabled"
)

TEXT_FIELDS = (
    "asset_id",
    "name",
    "provider",
    "resource_type"
)

ALLOWED_PROVIDERS = {"AWS", "Azure", "GCP"}

ALLOWED_RESOURCE_TYPES = {"object_storage"}


def validate_assets(assets):
    if not isinstance(assets, list):
        raise ValueError("Asset inventory must be a list")

    if not assets:
        raise ValueError("Asset inventory must not be empty")

    seen_ids = set()

    for asset in assets:
        if not isinstance(asset, dict):
            raise ValueError("Each asset must be a dictionary")

        if not REQUIRED_FIELDS.issubset(asset):
            raise ValueError("Asset is missing required fields")

        for field in BOOLEAN_FIELDS:
            if type(asset[field]) is not bool:
                raise ValueError(f"{field} must be a boolean")

        for field in TEXT_FIELDS:
            if not isinstance(asset[field], str) or not asset[field].strip():
                raise ValueError(f"{field} must be a non-empty string")

        if asset["provider"] not in ALLOWED_PROVIDERS:
            raise ValueError("Unsupported cloud provider")

        if asset["resource_type"] not in ALLOWED_RESOURCE_TYPES:
            raise ValueError("Unsupported resource type")

        asset_id = asset["asset_id"]

        if asset_id in seen_ids:
            raise ValueError(f"Duplicate asset ID: {asset_id}")

        seen_ids.add(asset_id)

    return assets


def load_assets():
    with ASSET_FILE.open("r", encoding="utf-8") as file:
        assets = json.load(file)

    return validate_assets(assets)


if __name__ == "__main__":
    assets = load_assets()

    print("Total assets:", len(assets))

    for asset in assets:
        print(asset["asset_id"], "-", asset["name"])
