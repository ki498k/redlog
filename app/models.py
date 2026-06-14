from datetime import datetime
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel


EventSource = Literal["auth", "nginx", "firewall"]
FindingCategory = Literal["brute_force", "suspicious_ua", "ip_pattern"]
FindingSeverity = Literal["HIGH", "MEDIUM", "LOW"]


class NormalizedEvent(BaseModel):
    timestamp: datetime
    source: EventSource
    src_ip: str
    action: str
    user: Optional[str]
    path: Optional[str]
    status_code: Optional[int]
    user_agent: Optional[str]
    raw: str


class AnomalyFinding(BaseModel):
    rule_id: str
    category: FindingCategory
    severity: FindingSeverity
    src_ip: str
    count: int
    first_seen: datetime
    last_seen: datetime
    sources: List[str]
    evidence: List[str]
    summary_en: str
    summary_id: str


class IPCount(BaseModel):
    src_ip: str
    count: int


class TimelinePoint(BaseModel):
    timestamp: datetime
    count: int


class AnalysisReport(BaseModel):
    generated_at: datetime
    total_lines: int
    parsed_events: int
    skipped_lines: int
    source_breakdown: Dict[EventSource, int]
    severity_counts: Dict[FindingSeverity, int]
    findings: List[AnomalyFinding]
    top_ips: List[IPCount]
    timeline: List[TimelinePoint]
