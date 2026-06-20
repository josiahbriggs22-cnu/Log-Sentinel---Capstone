from datetime import datetime, timedelta
from core.models import LogEvent

def make_bruteforce_events(
        ip: str = "10.0.0.50",
        user: str = "root",
        failed_count = 12,
        interval_seconds = 8
):
    start = datetime(2026, 2, 25, 12, 0, 0)
    events = []
    t = start
    for i in range(failed_count):
        events.append(
            LogEvent(
                timestamp = t,
                host = "testhost1",
                service = "sshd",
                pid = 1234,
                message = f"Failed password for {user} from {ip} port 2222 ssh2",
                event_type = "ssh_failed",
                username = user,
                src_ip = ip,
            )
        )
        t += timedelta(seconds = interval_seconds)

    return events

def make_normal_events():
        return [
            LogEvent(
                timestamp = datetime(2026, 2, 25, 9, 0, 0),
                host = "testhost2",
                service = "sshd",
                pid = 1111,
                message = "accepted publickey for jack from 10.0.0.10 port 5555 ssh2",
                event_type = "ssh_success",
                username = "jack",
                src_ip = "10.0.0.10",
                meta = {}
            )
        ]