from collections import defaultdict
from typing import Any, Dict, List

from core.models import LogEvent


def extract_ip_features(events: List[LogEvent]) -> Dict[str, Dict[str, Any]]:
    by_ip = defaultdict(list)

    for e in events:
        if e.src_ip:
            by_ip[e.src_ip].append(e)

    features: Dict[str, Dict[str, Any]] = {}

    for ip, ip_events in by_ip.items():
        ip_events.sort(key=lambda e: e.timestamp)

        total = len(ip_events)
        ssh_failed = sum(1 for e in ip_events if e.event_type == "ssh_failed")
        ssh_success = sum(1 for e in ip_events if e.event_type == "ssh_success")
        invalid_user = sum(1 for e in ip_events if e.event_type == "invalid_user")
        web_attack = sum(
            1 for e in ip_events
            if e.event_type in {"sqli_attempt", "path_traversal", "scanner_activity"}
        )
        http_post = sum(1 for e in ip_events if e.event_type == "http_post")
        http_get = sum(1 for e in ip_events if e.event_type == "http_get")

        unique_users = len({e.username for e in ip_events if e.username})
        unique_event_types = len({e.event_type for e in ip_events})

        first_ts = ip_events[0].timestamp
        last_ts = ip_events[-1].timestamp
        duration_seconds = max((last_ts - first_ts).total_seconds(), 1.0)
        rate_per_minute = total / (duration_seconds / 60.0)

        had_success_after_failures = 0
        seen_failures = 0
        for e in ip_events:
            if e.event_type == "ssh_failed":
                seen_failures += 1
            elif e.event_type == "ssh_success" and seen_failures > 0:
                had_success_after_failures = 1
                break

        features[ip] = {
            "ip": ip,
            "total_events": total,
            "ssh_failed": ssh_failed,
            "ssh_success": ssh_success,
            "invalid_user": invalid_user,
            "web_attack": web_attack,
            "http_post": http_post,
            "http_get": http_get,
            "unique_users": unique_users,
            "unique_event_types": unique_event_types,
            "duration_seconds": duration_seconds,
            "rate_per_minute": rate_per_minute,
            "success_after_failures_flag": had_success_after_failures,
        }

    return features