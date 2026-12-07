
import re


def parse_log_line(line):
    """
    Extract useful information from one SSH log line.
    """

    pattern = (
        r"^(?P<month>\w{3})\s+"
        r"(?P<day>\d{1,2})\s+"
        r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
        r"(?P<hostname>\S+)\s+"
        r"sshd\[(?P<pid>\d+)\]:\s+"
        r"(?P<message>.+)$"
    )

    match = re.search(pattern, line)

    if not match:
        return None

    message = match.group("message")

    auth_pattern = (
        r"(?P<status>Accepted|Failed) password for "
        r"(?P<username>\S+) from "
        r"(?P<source_ip>\d{1,3}(?:\.\d{1,3}){3}) "
        r"port (?P<port>\d+)"
    )

    auth_match = re.search(auth_pattern, message)

    if not auth_match:
        return None

    status = auth_match.group("status")

    event = {
        "month": match.group("month"),
        "day": int(match.group("day")),
        "time": match.group("time"),
        "hostname": match.group("hostname"),
        "pid": int(match.group("pid")),
        "username": auth_match.group("username"),
        "source_ip": auth_match.group("source_ip"),
        "port": int(auth_match.group("port")),
        "status": status,
        "raw_log": line.strip()
    }

    return event


def parse_log_file(file_path):
    """
    Read a log file and parse all valid authentication events.
    """

    events = []

    with open(file_path, "r", encoding="utf-8") as file:
        for line in file:
            event = parse_log_line(line)

            if event is not None:
                events.append(event)

    return events
