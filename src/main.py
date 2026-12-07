
from alert_manager import (
    save_alerts_json,
    save_alerts_csv,
    count_alerts_by_severity
)

from log_parser import parse_log_file
from detection import (
    detect_brute_force,
    detect_suspicious_login
)

# Load log events
events = parse_log_file("data/sample_auth.log")

# Run detection rules
brute_force_alerts = detect_brute_force(events)
suspicious_alerts = detect_suspicious_login(events)

# Combine all alerts
all_alerts = brute_force_alerts + suspicious_alerts

# Export alerts
save_alerts_json(all_alerts)
save_alerts_csv(all_alerts)

# Count alerts by severity
summary = count_alerts_by_severity(all_alerts)

print("\n===== SEVERITY SUMMARY =====")

for severity, count in summary.items():
    print(f"{severity}: {count}")

# Display results
print("===== MINI SOC - DETECTION ENGINE =====")

print(f"\nTotal events analyzed: {len(events)}")
print(f"Total alerts detected: {len(all_alerts)}")

for alert in all_alerts:
    print("\n-----------------------------")
    print("Type:", alert["type"])
    print("IP:", alert["source_ip"])
    print("Severity:", alert["severity"])
    print("Failed attempts:", alert["failed_attempts"])
    print("Description:", alert["description"])
