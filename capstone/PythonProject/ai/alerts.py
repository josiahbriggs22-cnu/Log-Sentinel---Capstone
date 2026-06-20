from typing import Dict, List, Optional

from core.models import Alert, LogEvent


def build_ai_anomaly_alerts(
    events: List[LogEvent],
    anomaly_results: Dict[str, object],
    existing_alerts: Optional[List[Alert]] = None,
    min_ai_score: float = 35.0,
    max_existing_rule_severity: int = 6,
) -> List[Alert]:
    by_ip_events = {}
    for e in events:
        if e.src_ip:
            by_ip_events.setdefault(e.src_ip, []).append(e)

    strongest_rule_by_ip = {}
    if existing_alerts:
        for a in existing_alerts:
            if not a.src_ip:
                continue
            strongest_rule_by_ip[a.src_ip] = max(
                strongest_rule_by_ip.get(a.src_ip, 0),
                a.severity
            )

    alerts: List[Alert] = []

    for ip, result in anomaly_results.items():
        if not getattr(result, "is_anomalous", False):
            continue

        ai_score = float(getattr(result, "anomaly_score", 0.0))
        if ai_score < min_ai_score:
            continue

        strongest_existing = strongest_rule_by_ip.get(ip, 0)
        if strongest_existing > max_existing_rule_severity:
            continue

        evidence = sorted(by_ip_events.get(ip, []), key=lambda e: e.timestamp)
        if not evidence:
            continue

        snapshot = getattr(result, "feature_snapshot", {})
        total_events = snapshot.get("total_events", len(evidence))
        unique_users = snapshot.get("unique_users", 0)
        unique_types = snapshot.get("unique_event_types", 0)
        rate_per_minute = snapshot.get("rate_per_minute", 0.0)

        severity = 5
        if ai_score >= 50:
            severity = 6
        if ai_score >= 75:
            severity = 7

        explanation = (
            f"AI anomaly detection flagged {ip} as unusual "
            f"(score={ai_score:.1f}/100). "
            f"Observed {total_events} events, {unique_users} unique usernames, "
            f"{unique_types} event types, rate {rate_per_minute:.2f}/min."
        )

        alerts.append(
            Alert(
                alert_type="ai_anomaly",
                severity=severity,
                start_time=evidence[0].timestamp,
                end_time=evidence[-1].timestamp,
                src_ip=ip,
                username=None,
                count=len(evidence),
                evidence=evidence[:50],
                explanation=explanation,
            )
        )

    return alerts