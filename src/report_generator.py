import json
from pathlib import Path

REPORTS_DIR = Path(__file__).resolve().parents[1] / "reports"


def write_json_report(findings, total_assets, total_rules):
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    total_checks = total_assets * total_rules

    report = {
        "summary": {
            "total_assets": total_assets,
            "total_rules": total_rules,
            "total_checks": total_checks,
            "passed_checks": total_checks - len(findings),
            "total_findings": len(findings)
        },
        "findings": findings
    }

    report_path = REPORTS_DIR / "security-report.json"

    with report_path.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)
        file.write("\n")

    return report_path


def csv_safe_text(value):
    if not isinstance(value, str):
        raise ValueError("CSV fields must be strings")

    if any(char in value for char in "\t\r\n"):
        raise ValueError("Unexpected control character")

    if value.lstrip().startswith(("=", "+", "-", "@", "＝", "＋", "－", "＠")):
        raise ValueError("Potential CSV formula detected")

    return value


def write_csv_report(findings):
    import csv

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    fields = [
        "asset_id",
        "provider",
        "rule_id",
        "title",
        "severity",
        "remediation"
    ]

    rows = [
        {field: csv_safe_text(finding[field]) for field in fields}
        for finding in findings
    ]

    report_path = REPORTS_DIR / "security-report.csv"

    with report_path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(
            file,
            fieldnames=fields,
            quoting=csv.QUOTE_ALL
        )

        writer.writeheader()
        writer.writerows(rows)

    return report_path
