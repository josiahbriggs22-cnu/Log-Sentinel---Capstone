import re
from datetime import datetime
from typing import List

from core.models import LogEvent

LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+'                              # client ip
    r'\S+\s+\S+\s+'                                 # ident/user
    r'\[(?P<time>[^\]]+)\]\s+'                      # [12/Mar/2026:02:41:35 +0000]
    r'"(?P<request>(?:\\.|[^"])*)"\s+'             # request, allow escaped quotes
    r'(?P<status>\d{3})\s+'                         # 200
    r'(?P<size>\S+)\s+'                             # 1234 or -
    r'"(?P<referrer>(?:\\.|[^"])*)"\s+'            # referrer
    r'"(?P<agent>(?:\\.|[^"])*)"$'                 # user-agent
)


def classify_event(method: str, url: str, agent: str) -> str:
    url_lower = url.lower()
    agent_lower = agent.lower()

    if "../" in url_lower or "%2e" in url_lower:
        return "path_traversal"

    if any(token in url_lower for token in [
        "union", "select", "php://input", "allow_url_include",
        "or+1=1", "or%201=1", "%27or%27", "md5(", "pearcmd"
    ]):
        return "sqli_attempt"

    if any(token in url_lower for token in [
        "phpunit", ".env", "wp-login", "boaform", "cgi-bin"
    ]):
        return "scanner_activity"

    if any(token in agent_lower for token in [
        "libredtail", "sqlmap", "nikto", "python-requests", "curl"
    ]):
        return "scanner_activity"

    if method.upper() == "POST":
        return "http_post"

    return "http_get"


def parse_access_log(path: str) -> List[LogEvent]:
    events: List[LogEvent] = []

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.rstrip("\n")
            m = LOG_RE.match(line)
            if not m:
                continue

            try:
                timestamp = datetime.strptime(m["time"], "%d/%b/%Y:%H:%M:%S %z")
            except ValueError:
                continue

            request = m["request"].replace(r"\"", '"').strip()
            parts = request.split()

            if len(parts) >= 2:
                method = parts[0]
                url = parts[1]
            else:
                method = "UNKNOWN"
                url = request

            status = int(m["status"])
            size_raw = m["size"]
            size = int(size_raw) if size_raw.isdigit() else 0
            referrer = m["referrer"].replace(r"\"", '"')
            agent = m["agent"].replace(r"\"", '"')
            ip = m["ip"]

            event_type = classify_event(method, url, agent)

            events.append(
                LogEvent(
                    timestamp=timestamp,
                    host="webserver",
                    service="http",
                    pid=None,
                    message=request,
                    event_type=event_type,
                    username=None,
                    src_ip=ip,
                    meta={
                        "method": method,
                        "url": url,
                        "status": status,
                        "size": size,
                        "referrer": referrer,
                        "agent": agent,
                    }
                )
            )

    return events