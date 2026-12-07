
import json
import csv
import os


def save_alerts_json(alerts, file_path="reports/alerts.json"):
    """
    Save security alerts into a JSON file.
    """

    os.makedirs(os.path.dirname(file_path), exist_ok=True)

    with open(file_path, "w", encoding="utf-8") as file:
        json.dump(alerts, file, indent=4)

    print(f"JSON report saved: {file_path}")


def save_alerts_csv(alerts, file_path="reports/alerts.csv"):
    """
    Export security alerts into a CSV file.
    """

    os.makedirs(os.path.dirname(file_path), exist_ok=True)

    if not alerts:
        print("No alerts to export.")
        return

    fieldnames = alerts[0].keys()

    with open(file_path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)

        writer.writeheader()
        writer.writerows(alerts)

    print(f"CSV report saved: {file_path}")


def count_alerts_by_severity(alerts):
    """
    Count alerts according to their severity.
    """

    summary = {
        "High": 0,
        "Medium": 0,
        "Low": 0
    }

    for alert in alerts:
        severity = alert["severity"]

        if severity in summary:
            summary[severity] += 1

    return summary
