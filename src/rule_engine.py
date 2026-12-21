import json
from pathlib import Path


RULES_FILE = Path(__file__).resolve().parents[1] / "config" / "security-rules.json"


def check_public_access(asset):
    return asset["public_access"] is True


def check_encryption(asset):
    return asset["encryption_enabled"] is False


def check_logging(asset):
    return asset["logging_enabled"] is False


RULE_CHECKS = {
    "CSPM-001": check_public_access,
    "CSPM-002": check_encryption,
    "CSPM-003": check_logging
}


def load_rule_catalog():
    with RULES_FILE.open("r", encoding="utf-8") as file:
        rules = json.load(file)

    rule_ids = [rule["rule_id"] for rule in rules]

    if len(rule_ids) != len(set(rule_ids)):
        raise ValueError("Duplicate security rule IDs")

    if set(rule_ids) != set(RULE_CHECKS):
        raise ValueError("Security rule mapping mismatch")

    return rules
