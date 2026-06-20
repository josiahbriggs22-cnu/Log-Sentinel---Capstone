from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, Dict, Any, List


@dataclass(frozen=True)
class LogEvent:
    timestamp: datetime
    host: str
    service: str
    pid: Optional[int]
    message: str

    # extracted fields in theory. this whole part might need to be restructured once I get the logs
    event_type: str
    username: Optional[str] = None
    src_ip: Optional[str] = None
    meta: dict[str, Any] = field(default_factory = dict) # parse any extra fields

@dataclass(frozen=True)
class Alert:
    alert_type: str
    severity: int
    start_time: datetime
    end_time: datetime
    src_ip: Optional[str]
    username: Optional[str]
    count: int
    evidence: List[LogEvent]    # supporting events
    explanation: str

@dataclass(frozen=True)
class Incident:
    incident_type: str
    severity: int
    start_time: datetime
    end_time: datetime
    key: str
    alerts: List[Alert]
    summary: str
    score: int = 0
    rule_score: int = 0
    ai_score: float = 0.0
    ai_flagged: bool = False