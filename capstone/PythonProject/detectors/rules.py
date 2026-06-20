from datetime import timedelta
from typing import List, Dict
from collections import defaultdict

from core.models import LogEvent, Alert


def detect_bruteforce_by_ip(
    events: List[LogEvent],
    window_minutes: int = 2,
    threshold: int = 10
) -> List[Alert]:
    failed = [e for e in events if e.event_type == "ssh_failed" and e.src_ip]
    failed.sort(key=lambda e: e.timestamp)

    alerts: List[Alert] = []
    by_ip: Dict[str, List[LogEvent]] = defaultdict(list)
    window = timedelta(minutes=window_minutes)

    for e in failed:
        ip = e.src_ip
        by_ip[ip].append(e)

        while by_ip[ip] and (e.timestamp - by_ip[ip][0].timestamp) > window:
            by_ip[ip].pop(0)

        if len(by_ip[ip]) >= threshold:
            evidence = list(by_ip[ip])
            alerts.append(
                Alert(
                    alert_type="bruteforce_ip",
                    severity=8,
                    start_time=evidence[0].timestamp,
                    end_time=evidence[-1].timestamp,
                    src_ip=ip,
                    username=None,
                    count=len(evidence),
                    evidence=evidence,
                    explanation=f"{len(evidence)} failed SSH logins from {ip} within {window_minutes} minutes."
                )
            )
            by_ip[ip].clear()

    return alerts


def detect_failed_login_clusters(
    events: List[LogEvent],
    window_minutes: int = 15,
    threshold: int = 3
) -> List[Alert]:
    failed = [e for e in events if e.event_type == "ssh_failed" and e.src_ip]
    failed.sort(key=lambda e: e.timestamp)

    alerts: List[Alert] = []
    by_ip: Dict[str, List[LogEvent]] = defaultdict(list)
    window = timedelta(minutes=window_minutes)

    for e in failed:
        ip = e.src_ip
        by_ip[ip].append(e)

        while by_ip[ip] and (e.timestamp - by_ip[ip][0].timestamp) > window:
            by_ip[ip].pop(0)

        if len(by_ip[ip]) >= threshold:
            evidence = list(by_ip[ip])
            alerts.append(
                Alert(
                    alert_type="failed_login_cluster",
                    severity=6,
                    start_time=evidence[0].timestamp,
                    end_time=evidence[-1].timestamp,
                    src_ip=ip,
                    username=None,
                    count=len(evidence),
                    evidence=evidence,
                    explanation=f"{len(evidence)} failed SSH logins from {ip} within {window_minutes} minutes."
                )
            )
            by_ip[ip].clear()

    return alerts


def detect_invalid_user_attempts(
    events: List[LogEvent],
    threshold: int = 2
) -> List[Alert]:
    invalid = [e for e in events if e.event_type == "invalid_user" and e.src_ip]

    by_ip: Dict[str, List[LogEvent]] = defaultdict(list)
    for e in invalid:
        by_ip[e.src_ip].append(e)

    alerts: List[Alert] = []

    for ip, evidence in by_ip.items():
        if len(evidence) >= threshold:
            usernames = sorted({e.username for e in evidence if e.username})
            alerts.append(
                Alert(
                    alert_type="invalid_user_attempts",
                    severity=7,
                    start_time=min(e.timestamp for e in evidence),
                    end_time=max(e.timestamp for e in evidence),
                    src_ip=ip,
                    username=None,
                    count=len(evidence),
                    evidence=evidence,
                    explanation=f"{len(evidence)} invalid-user attempts from {ip}. Usernames targeted: {', '.join(usernames[:10])}."
                )
            )

    return alerts


def detect_root_login(events: List[LogEvent]) -> List[Alert]:
    alerts: List[Alert] = []

    for e in events:
        if e.event_type == "ssh_success" and e.username == "root":
            alerts.append(
                Alert(
                    alert_type="root_login",
                    severity=10,
                    start_time=e.timestamp,
                    end_time=e.timestamp,
                    src_ip=e.src_ip,
                    username="root",
                    count=1,
                    evidence=[e],
                    explanation=f"Root login detected from {e.src_ip}."
                )
            )

    return alerts


def detect_ssh_success(events: List[LogEvent]) -> List[Alert]:
    alerts: List[Alert] = []

    for e in events:
        if e.event_type == "ssh_success":
            severity = 10 if e.username == "root" else 1
            alerts.append(
                Alert(
                    alert_type="ssh_success",
                    severity=severity,
                    start_time=e.timestamp,
                    end_time=e.timestamp,
                    src_ip=e.src_ip,
                    username=e.username,
                    count=1,
                    evidence=[e],
                    explanation=f"Successful SSH login for {e.username} from {e.src_ip}."
                )
            )

    return alerts


def detect_success_after_failures(
    events: List[LogEvent],
    lookback_minutes: int = 20,
    min_failures: int = 2
) -> List[Alert]:
    alerts: List[Alert] = []

    failures_by_ip: Dict[str, List[LogEvent]] = defaultdict(list)
    failures = [e for e in events if e.event_type == "ssh_failed" and e.src_ip]
    successes = [e for e in events if e.event_type == "ssh_success" and e.src_ip]

    for f in failures:
        failures_by_ip[f.src_ip].append(f)

    window = timedelta(minutes=lookback_minutes)

    for s in successes:
        prior = [
            f for f in failures_by_ip[s.src_ip]
            if timedelta(0) <= (s.timestamp - f.timestamp) <= window
        ]
        if len(prior) >= min_failures:
            evidence = prior + [s]
            alerts.append(
                Alert(
                    alert_type="success_after_failures",
                    severity=9 if s.username == "root" else 7,
                    start_time=evidence[0].timestamp,
                    end_time=evidence[-1].timestamp,
                    src_ip=s.src_ip,
                    username=s.username,
                    count=len(evidence),
                    evidence=evidence,
                    explanation=f"Successful SSH login for {s.username} from {s.src_ip} after {len(prior)} recent failures."
                )
            )

    return alerts


def detect_web_attacks(events: List[LogEvent]) -> List[Alert]:
    suspicious = [
        e for e in events
        if e.event_type in {"sqli_attempt", "path_traversal", "scanner_activity"}
    ]

    if not suspicious:
        return []

    suspicious.sort(key=lambda e: e.timestamp)
    alerts: List[Alert] = []
    by_ip: Dict[str, List[LogEvent]] = defaultdict(list)

    for e in suspicious:
        if e.src_ip:
            by_ip[e.src_ip].append(e)

    for ip, evidence in by_ip.items():
        attack_types = sorted({ev.event_type for ev in evidence})
        alerts.append(
            Alert(
                alert_type="web_attack",
                severity=9,
                start_time=evidence[0].timestamp,
                end_time=evidence[-1].timestamp,
                src_ip=ip,
                username=None,
                count=len(evidence),
                evidence=evidence,
                explanation=f"{len(evidence)} suspicious web requests from {ip}: {', '.join(attack_types)}."
            )
        )

    return alerts


def run_all_rules(events: List[LogEvent]) -> List[Alert]:
    alerts: List[Alert] = []
    alerts.extend(detect_bruteforce_by_ip(events))
    alerts.extend(detect_failed_login_clusters(events))
    alerts.extend(detect_invalid_user_attempts(events))
    alerts.extend(detect_root_login(events))
    alerts.extend(detect_ssh_success(events))
    alerts.extend(detect_success_after_failures(events))
    alerts.extend(detect_web_attacks(events))
    return alerts
