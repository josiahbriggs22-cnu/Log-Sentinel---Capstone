import re
from datetime import datetime
from typing import List

from core.models import LogEvent

PREFIX_RE = re.compile(
    r'^(?P<timestamp>\S+)\s+'
    r'(?P<host>\S+)\s+'
    r'(?P<service>[\w\-/]+)'
    r'(?:\[(?P<pid>\d+)\])?:\s+'
    r'(?P<msg>.*)$'
)

FAILED_RE = re.compile(
    r'Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)'
)

SUCCESS_RE = re.compile(
    r'Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+)'
)

INVALID_USER_RE = re.compile(
    r'Invalid user (?P<user>\S+) from (?P<ip>\S+)'
)

CONN_CLOSED_RE = re.compile(
    r'Connection closed by (?P<ip>\S+) port \d+'
)

CONN_CLOSED_USER_RE = re.compile(
    r'Connection closed by (?:invalid user |authenticating user )?(?P<user>\S+)? ?(?P<ip>\S+)'
)

DISCONNECTED_RE = re.compile(
    r'Disconnected from user (?P<user>\S+) (?P<ip>\S+) port \d+'
)

RECEIVED_DISCONNECT_RE = re.compile(
    r'Received disconnect from (?P<ip>\S+) port \d+'
)


def parse_auth_log(path: str) -> List[LogEvent]:
    events: List[LogEvent] = []

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.rstrip("\n")
            m = PREFIX_RE.match(line)
            if not m:
                continue

            try:
                timestamp = datetime.fromisoformat(m["timestamp"])
            except ValueError:
                continue

            msg = m["msg"]
            event_type = "other"
            username = None
            src_ip = None

            fm = FAILED_RE.search(msg)
            sm = SUCCESS_RE.search(msg)
            im = INVALID_USER_RE.search(msg)
            dsm = DISCONNECTED_RE.search(msg)
            rdm = RECEIVED_DISCONNECT_RE.search(msg)
            ccm = CONN_CLOSED_RE.search(msg)
            ccu = CONN_CLOSED_USER_RE.search(msg)

            if fm:
                event_type = "ssh_failed"
                username = fm["user"]
                src_ip = fm["ip"]
            elif sm:
                event_type = "ssh_success"
                username = sm["user"]
                src_ip = sm["ip"]
            elif im:
                event_type = "invalid_user"
                username = im["user"]
                src_ip = im["ip"]
            elif dsm:
                event_type = "disconnected"
                username = dsm["user"]
                src_ip = dsm["ip"]
            elif rdm:
                event_type = "received_disconnect"
                src_ip = rdm["ip"]
            elif ccm:
                event_type = "connection_closed"
                src_ip = ccm["ip"]
            elif ccu:
                event_type = "connection_closed"
                username = ccu.groupdict().get("user")
                src_ip = ccu["ip"]

            events.append(
                LogEvent(
                    timestamp=timestamp,
                    host=m["host"],
                    service=m["service"],
                    pid=int(m["pid"]) if m["pid"] else None,
                    message=msg,
                    event_type=event_type,
                    username=username,
                    src_ip=src_ip,
                    meta={}
                )
            )

    return events