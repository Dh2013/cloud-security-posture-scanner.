from src.asset_loader import load_assets
from src.rule_engine import load_rule_catalog, RULE_CHECKS
from src.report_generator import write_json_report, write_csv_report


def scan_assets(assets, rules):
    findings = []

    for asset in assets:
        for rule in rules:
            rule_id = rule["rule_id"]
            check_function = RULE_CHECKS[rule_id]

            if check_function(asset):
                findings.append({
                    "asset_id": asset["asset_id"],
                    "provider": asset["provider"],
                    "rule_id": rule_id,
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "remediation": rule["remediation"]
                })

    return findings


def main():
    assets = load_assets()
    rules = load_rule_catalog()
    findings = scan_assets(assets, rules)

    print("Cloud Security Posture Scanner")
    print("Total assets:", len(assets))

    for finding in findings:
        print("\nAsset:", finding["asset_id"])
        print("Provider:", finding["provider"])
        print("Rule:", finding["rule_id"])
        print("Issue:", finding["title"])
        print("Severity:", finding["severity"])
        print("Remediation:", finding["remediation"])

    total_checks = len(assets) * len(rules)

    print("\nSecurity Summary")
    print("Total checks:", total_checks)
    print("Passed checks:", total_checks - len(findings))
    print("Total findings:", len(findings))

    json_report = write_json_report(findings, len(assets), len(rules))
    csv_report = write_csv_report(findings)

    print("\nReports generated:")
    print("JSON:", json_report)
    print("CSV:", csv_report)


if __name__ == "__main__":
    main()
