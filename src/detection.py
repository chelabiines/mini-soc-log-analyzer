
from datetime import datetime, timedelta
from collections import defaultdict


def get_event_datetime(event):
    """
    Convert an event date and time into a datetime object.
    """

    timestamp = (
        f"{event['month']} "
        f"{event['day']} "
        f"{event['time']}"
    )

    return datetime.strptime(
    f"{timestamp} 2026",
    "%b %d %H:%M:%S %Y"
)


def detect_brute_force(events, threshold=5, window_minutes=10):

    alerts = []
    failed_events = defaultdict(list)

    # Group failed login attempts by IP address
    for event in events:
        if event["status"] == "Failed":
            failed_events[event["source_ip"]].append(event)

    # Analyze each IP address
    for ip, attempts in failed_events.items():

        attempts.sort(key=get_event_datetime)

        for i, current_event in enumerate(attempts):

            start_time = get_event_datetime(current_event)
            end_time = start_time + timedelta(minutes=window_minutes)

            recent_attempts = [
                event for event in attempts
                if start_time <= get_event_datetime(event) <= end_time
            ]

            if len(recent_attempts) >= threshold:

                alerts.append({
                    "type": "SSH Brute Force",
                    "source_ip": ip,
                    "severity": "High",
                    "failed_attempts": len(recent_attempts),
                    "timestamp": current_event["time"],
                    "description": (
                        f"{len(recent_attempts)} failed login attempts "
                        f"detected from {ip}"
                    )
                })

                break

    return alerts


def detect_suspicious_login(events, threshold=3, window_minutes=10):

    alerts = []

    # Group events by IP address
    events_by_ip = defaultdict(list)

    for event in events:
        events_by_ip[event["source_ip"]].append(event)

    for ip, ip_events in events_by_ip.items():

        ip_events.sort(key=get_event_datetime)

        for i, event in enumerate(ip_events):

            if event["status"] != "Accepted":
                continue

            login_time = get_event_datetime(event)

            previous_failures = [
                previous_event
                for previous_event in ip_events[:i]
                if previous_event["status"] == "Failed"
                and login_time - get_event_datetime(previous_event)
                <= timedelta(minutes=window_minutes)
            ]

            if len(previous_failures) >= threshold:

                alerts.append({
                    "type": "Suspicious Login",
                    "source_ip": ip,
                    "severity": "Medium",
                    "failed_attempts": len(previous_failures),
                    "timestamp": event["time"],
                    "description": (
                        f"Successful login after "
                        f"{len(previous_failures)} failed attempts "
                        f"from {ip}"
                    )
                })

    return alerts
