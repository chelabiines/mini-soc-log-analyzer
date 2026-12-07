
import unittest

from src.detection import (
    detect_brute_force,
    detect_suspicious_login
)


def create_event(status, time, ip="192.168.1.105"):
    return {
        "month": "Dec",
        "day": 6,
        "time": time,
        "status": status,
        "source_ip": ip
    }


class TestDetection(unittest.TestCase):

    def test_brute_force_detected(self):
        events = [
            create_event("Failed", "10:00:00"),
            create_event("Failed", "10:01:00"),
            create_event("Failed", "10:02:00"),
            create_event("Failed", "10:03:00"),
            create_event("Failed", "10:04:00")
        ]

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "High")

    def test_brute_force_not_detected(self):
        events = [
            create_event("Failed", "10:00:00"),
            create_event("Failed", "10:01:00"),
            create_event("Failed", "10:02:00")
        ]

        alerts = detect_brute_force(events)

        self.assertEqual(len(alerts), 0)

    def test_suspicious_login_detected(self):
        events = [
            create_event("Failed", "10:00:00"),
            create_event("Failed", "10:01:00"),
            create_event("Failed", "10:02:00"),
            create_event("Accepted", "10:03:00")
        ]

        alerts = detect_suspicious_login(events)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "Medium")

    def test_suspicious_login_not_detected(self):
        events = [
            create_event("Failed", "10:00:00"),
            create_event("Failed", "10:01:00"),
            create_event("Accepted", "10:02:00")
        ]

        alerts = detect_suspicious_login(events)

        self.assertEqual(len(alerts), 0)


if __name__ == "__main__":
    unittest.main()
