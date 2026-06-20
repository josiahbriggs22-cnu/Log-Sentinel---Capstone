from collections import defaultdict
from typing import Dict, List, Optional, Set

from core.models import Alert, Incident


def _compute_incident_score(alerts: List[Alert]) -> int:
    if not alerts:
        return 0

    max_severity = max(a.severity for a in alerts)
    total_count = sum(a.count for a in alerts)
    unique_types: Set[str] = {a.alert_type for a in alerts}

    score = 0
    score += max_severity * 10
    score += min(total_count, 500)
    score += len(unique_types) * 5

    if "bruteforce_ip" in unique_types and "failed_login_cluster" in unique_types:
        score += 15
    if "invalid_user_attempts" in unique_types and "bruteforce_ip" in unique_types:
        score += 20
    if "failed_login_cluster" in unique_types and "success_after_failures" in unique_types:
        score += 30
    if "invalid_user_attempts" in unique_types and "success_after_failures" in unique_types:
        score += 25
    if "root_login" in unique_types:
        score += 25
    if "web_attack" in unique_types:
        score += 15
    if "ai_anomaly" in unique_types:
        score += 10

    if total_count >= 50:
        score += 10
    if total_count >= 200:
        score += 20

    if unique_types == {"ssh_success"}:
        score -= 15

    return max(score, 0)


def _choose_primary_type(alerts: List[Alert]) -> str:
    if not alerts:
        return "unknown"

    type_counts: Dict[str, int] = defaultdict(int)
    type_severity: Dict[str, int] = defaultdict(int)

    for a in alerts:
        type_counts[a.alert_type] += a.count
        type_severity[a.alert_type] = max(type_severity[a.alert_type], a.severity)

    return max(type_counts.keys(), key=lambda t: (type_severity[t], type_counts[t]))


def _format_duration(start_time, end_time) -> str:
    seconds = max((end_time - start_time).total_seconds(), 0.0)

    if seconds < 60:
        return f"{seconds:.0f} seconds"

    minutes = seconds / 60.0
    if minutes < 60:
        return f"{minutes:.1f} minutes"

    hours = minutes / 60.0
    return f"{hours:.1f} hours"


def _build_summary(key: str, alerts: List[Alert], rule_score: int, ai_score: float, ai_flag: bool) -> str:
    if not alerts:
        return f"No alerts for {key}"

    primary_type = _choose_primary_type(alerts)
    max_severity = max(a.severity for a in alerts)
    total_count = sum(a.count for a in alerts)
    start_time = min(a.start_time for a in alerts)
    end_time = max(a.end_time for a in alerts)
    duration_text = _format_duration(start_time, end_time)

    evidence_usernames = sorted({
        e.username
        for a in alerts
        for e in a.evidence
        if e.username
    })[:8]

    if primary_type == "invalid_user_attempts":
        text = (
            f"High-volume invalid-user probing from {key}. "
            f"{total_count} username guesses were observed over approximately {duration_text}."
        )
        if evidence_usernames:
            text += f" Targeted usernames included: {', '.join(evidence_usernames)}."
    elif primary_type == "bruteforce_ip":
        text = (
            f"Likely SSH brute-force activity from {key}. "
            f"{total_count} failed logins were observed over approximately {duration_text}."
        )
    elif primary_type == "success_after_failures":
        text = (
            f"Possible compromise pattern from {key}. "
            f"A successful login followed repeated recent failures within about {duration_text}."
        )
    elif primary_type == "root_login":
        text = (
            f"Root access was obtained from {key}. "
            f"This is high priority and should be reviewed immediately."
        )
    elif primary_type == "web_attack":
        attack_types = sorted({
            e.event_type
            for a in alerts
            for e in a.evidence
            if e.event_type in {"sqli_attempt", "path_traversal", "scanner_activity"}
        })
        text = (
            f"Suspicious web attack activity from {key}. "
            f"{total_count} suspicious requests were observed over approximately {duration_text}."
        )
        if attack_types:
            text += f" Observed patterns included: {', '.join(attack_types[:6])}."
    elif primary_type == "ai_anomaly":
        text = (
            f"AI anomaly detection marked {key} as behaviorally unusual over approximately {duration_text}. "
            f"This host should be reviewed even though it did not strongly match existing attack rules."
        )
    else:
        text = (
            f"Suspicious activity from {key}. "
            f"{total_count} events were grouped over approximately {duration_text}."
        )

    text += (
        f"\n\nRule Score: {rule_score} | "
        f"AI Score: {ai_score:.1f}/100 | "
        f"AI Flagged: {'yes' if ai_flag else 'no'} | "
        f"Max Severity: {max_severity}"
    )

    return text


def group_alerts_into_incidents(
    alerts: List[Alert],
    anomaly_results: Optional[Dict[str, object]] = None
) -> List[Incident]:
    grouped: Dict[str, List[Alert]] = defaultdict(list)

    for alert in alerts:
        key = alert.src_ip if alert.src_ip else "unknown"
        grouped[key].append(alert)

    incidents: List[Incident] = []

    for key, grouped_alerts in grouped.items():
        grouped_alerts.sort(key=lambda a: a.start_time)

        rule_score = _compute_incident_score(grouped_alerts)
        primary_type = _choose_primary_type(grouped_alerts)
        severity = max((a.severity for a in grouped_alerts), default=0)
        start_time = min(a.start_time for a in grouped_alerts)
        end_time = max(a.end_time for a in grouped_alerts)

        ai_score = 0.0
        ai_flag = False
        ai_boost = 0

        if anomaly_results and key in anomaly_results:
            result = anomaly_results[key]
            ai_score = float(result.anomaly_score)   # now 0-100
            ai_flag = bool(result.is_anomalous)

            if ai_flag:
                ai_boost += 20

            ai_boost += min(int(ai_score / 4), 25)

        total_score = rule_score
        summary = _build_summary(key, grouped_alerts, rule_score, ai_score, ai_flag)

        incident = Incident(
            incident_type=primary_type,
            severity=severity,
            start_time=start_time,
            end_time=end_time,
            key=key,
            alerts=grouped_alerts,
            summary=summary,
            score=total_score,
            rule_score=rule_score,
            ai_score=ai_score,
            ai_flagged=ai_flag,
        )

        incidents.append(incident)

    incidents.sort(
        key=lambda inc: (
            -inc.score,
            -inc.severity,
            -sum(a.count for a in inc.alerts),
            inc.start_time
        )
    )

    return incidents