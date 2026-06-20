from dataclasses import dataclass
from typing import Dict, List

from sklearn.ensemble import IsolationForest

from ai.features import extract_ip_features
from core.models import LogEvent


@dataclass(frozen=True)
class AnomalyResult:
    ip: str
    anomaly_score: float          # normalized 0-100 score
    is_anomalous: bool
    feature_snapshot: Dict[str, float]


def _to_matrix(feature_map: Dict[str, Dict[str, float]]):
    ips = []
    rows = []

    for ip, f in feature_map.items():
        ips.append(ip)
        rows.append([
            f["total_events"],
            f["ssh_failed"],
            f["ssh_success"],
            f["invalid_user"],
            f["web_attack"],
            f["http_post"],
            f["http_get"],
            f["unique_users"],
            f["unique_event_types"],
            f["duration_seconds"],
            f["rate_per_minute"],
            f["success_after_failures_flag"],
        ])

    return ips, rows


def _normalize_scores(raw_anomaly_scores: List[float]) -> List[float]:
    """
    Convert raw anomaly scores into a 0-100 scale where:
    0   = least anomalous in this run
    100 = most anomalous in this run
    """
    if not raw_anomaly_scores:
        return []

    low = min(raw_anomaly_scores)
    high = max(raw_anomaly_scores)

    if high - low < 1e-9:
        return [0.0 for _ in raw_anomaly_scores]

    return [
        ((score - low) / (high - low)) * 100.0
        for score in raw_anomaly_scores
    ]


def run_anomaly_detection(
    events: List[LogEvent],
    contamination: float = 0.1,
    random_state: int = 42
) -> Dict[str, AnomalyResult]:
    feature_map = extract_ip_features(events)

    if len(feature_map) < 3:
        return {}

    ips, X = _to_matrix(feature_map)

    model = IsolationForest(
        contamination=contamination,
        random_state=random_state
    )
    model.fit(X)

    # decision_function: higher = more normal
    raw_scores = model.decision_function(X)
    preds = model.predict(X)

    # flip so higher = more anomalous
    raw_anomaly_scores = [-float(score) for score in raw_scores]
    normalized_scores = _normalize_scores(raw_anomaly_scores)

    results: Dict[str, AnomalyResult] = {}

    for ip, norm_score, pred in zip(ips, normalized_scores, preds):
        results[ip] = AnomalyResult(
            ip=ip,
            anomaly_score=round(norm_score, 1),
            is_anomalous=(pred == -1),
            feature_snapshot=feature_map[ip]
        )

    return results