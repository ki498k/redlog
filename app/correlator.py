from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Dict, Iterable, List, Sequence, Tuple

from app.models import (
    AnalysisReport,
    AnomalyFinding,
    IPCount,
    NormalizedEvent,
    TimelinePoint,
)


SENSITIVE_PATHS = {"/.env", "/wp-admin", "/phpmyadmin", "/admin", "/.git"}
OFFENSIVE_USER_AGENTS = ("sqlmap", "nikto", "hydra", "masscan", "nmap")
AUTOMATION_USER_AGENTS = (
    "sqlmap",
    "nikto",
    "nmap",
    "masscan",
    "hydra",
    "dirbuster",
    "gobuster",
    "python-requests",
    "curl",
)


def _timestamp_key(timestamp: datetime) -> datetime:
    if timestamp.tzinfo is not None:
        return timestamp.astimezone(timezone.utc).replace(tzinfo=None)
    return timestamp


def _sliding_window(
    events: Sequence[NormalizedEvent], window_seconds: int
) -> Tuple[List[NormalizedEvent], datetime, datetime]:
    ordered = sorted(events, key=lambda event: _timestamp_key(event.timestamp))
    best: List[NormalizedEvent] = []
    left = 0
    window = timedelta(seconds=window_seconds)

    for right, event in enumerate(ordered):
        while (
            left <= right
            and _timestamp_key(event.timestamp)
            - _timestamp_key(ordered[left].timestamp)
            > window
        ):
            left += 1
        candidate = ordered[left : right + 1]
        if len(candidate) > len(best):
            best = candidate

    if not best:
        first = datetime.now()
        return [], first, first
    first_seen = _timestamp_key(best[0].timestamp)
    last_seen = _timestamp_key(best[-1].timestamp)
    return best, first_seen, last_seen


def _brute_force_findings(
    events: Iterable[NormalizedEvent],
    burst_threshold: int,
    window_seconds: int,
) -> List[AnomalyFinding]:
    by_ip: Dict[str, List[NormalizedEvent]] = defaultdict(list)
    probing_by_ip: Dict[str, List[NormalizedEvent]] = defaultdict(list)

    for event in events:
        if event.source == "auth" and event.action in {"ssh_failed", "invalid_user"}:
            by_ip[event.src_ip].append(event)
        elif (
            event.source == "nginx"
            and event.status_code in {401, 403}
        ):
            by_ip[event.src_ip].append(event)
        if event.source == "nginx" and event.path in SENSITIVE_PATHS:
            probing_by_ip[event.src_ip].append(event)

    findings: List[AnomalyFinding] = []
    for src_ip, candidates in by_ip.items():
        window_events, first_seen, last_seen = _sliding_window(
            candidates, window_seconds
        )
        count = len(window_events)
        if count < burst_threshold:
            continue
        probing = probing_by_ip.get(src_ip, [])
        severity = (
            "HIGH"
            if count >= burst_threshold * 2 or probing
            else "MEDIUM"
        )
        evidence = [event.raw for event in window_events]
        if probing:
            evidence.extend(event.raw for event in probing[:5])
        unique_evidence = list(dict.fromkeys(evidence))
        sources = sorted({event.source for event in window_events})
        findings.append(
            AnomalyFinding(
                rule_id="BF-001",
                category="brute_force",
                severity=severity,
                src_ip=src_ip,
                count=count,
                first_seen=first_seen,
                last_seen=last_seen,
                sources=sources,
                evidence=unique_evidence,
                summary_en=(
                    f"{count} authentication failures or 401/403 responses from "
                    f"{src_ip} occurred within {window_seconds} seconds."
                ),
                summary_id=(
                    f"{count} authentication failure atau response 401/403 dari "
                    f"{src_ip} terjadi dalam {window_seconds} detik."
                ),
            )
        )
    return findings


def _suspicious_user_agent_findings(
    events: Iterable[NormalizedEvent],
) -> List[AnomalyFinding]:
    by_ip: Dict[str, List[NormalizedEvent]] = defaultdict(list)

    for event in events:
        if event.source != "nginx":
            continue
        agent = (event.user_agent or "").strip().lower()
        if not agent or agent == "-" or any(marker in agent for marker in AUTOMATION_USER_AGENTS):
            by_ip[event.src_ip].append(event)

    findings: List[AnomalyFinding] = []
    for src_ip, matches in by_ip.items():
        ordered = sorted(matches, key=lambda event: _timestamp_key(event.timestamp))
        offensive = any(
            marker in (event.user_agent or "").strip().lower()
            for event in ordered
            for marker in OFFENSIVE_USER_AGENTS
        )
        empty_agent = any(
            not (event.user_agent or "").strip()
            or (event.user_agent or "").strip() == "-"
            for event in ordered
        )
        severity = "HIGH" if offensive else "MEDIUM"
        agent_names = sorted(
            {
                (event.user_agent or "").strip()
                for event in ordered
                if (event.user_agent or "").strip() and (event.user_agent or "").strip() != "-"
            }
        )
        if empty_agent:
            agent_names.append("empty")
        count = len(ordered)
        findings.append(
            AnomalyFinding(
                rule_id="UA-001",
                category="suspicious_ua",
                severity=severity,
                src_ip=src_ip,
                count=count,
                first_seen=_timestamp_key(ordered[0].timestamp),
                last_seen=_timestamp_key(ordered[-1].timestamp),
                sources=["nginx"],
                evidence=[event.raw for event in ordered],
                summary_en=(
                    f"{src_ip} generated {count} Nginx request(s) with suspicious "
                    f"user-agent(s): {', '.join(agent_names)}."
                ),
                summary_id=(
                    f"{src_ip} menghasilkan {count} request Nginx dengan "
                    f"user-agent mencurigakan: {', '.join(agent_names)}."
                ),
            )
        )
    return findings


def _ip_pattern_findings(
    events: Iterable[NormalizedEvent],
) -> List[AnomalyFinding]:
    by_ip: Dict[str, List[NormalizedEvent]] = defaultdict(list)
    for event in events:
        by_ip[event.src_ip].append(event)

    findings: List[AnomalyFinding] = []
    for src_ip, matches in by_ip.items():
        ordered = sorted(matches, key=lambda event: _timestamp_key(event.timestamp))
        sources = sorted({event.source for event in ordered})
        probing = [
            event
            for event in ordered
            if event.source == "nginx" and event.path in SENSITIVE_PATHS
        ]
        cross_source = len(sources) >= 2
        if not cross_source and not probing:
            continue
        if cross_source and probing:
            severity = "HIGH"
        elif cross_source:
            severity = "MEDIUM"
        else:
            severity = "LOW"
        findings.append(
            AnomalyFinding(
                rule_id="IP-001",
                category="ip_pattern",
                severity=severity,
                src_ip=src_ip,
                count=len(ordered),
                first_seen=_timestamp_key(ordered[0].timestamp),
                last_seen=_timestamp_key(ordered[-1].timestamp),
                sources=sources,
                evidence=[event.raw for event in ordered],
                summary_en=(
                    f"{src_ip} appeared across {len(sources)} log source(s)"
                    f"{' and probed sensitive paths' if probing else ''}."
                ),
                summary_id=(
                    f"{src_ip} muncul di {len(sources)} sumber log"
                    f"{' dan melakukan probing pada sensitive path' if probing else ''}."
                ),
            )
        )
    return findings


def analyze_events(
    events: List[NormalizedEvent],
    total_lines: int,
    skipped_lines: int,
    burst_threshold: int = 5,
    window_seconds: int = 60,
) -> AnalysisReport:
    if burst_threshold < 1:
        raise ValueError("burst_threshold must be at least 1")
    if window_seconds < 1:
        raise ValueError("window_seconds must be at least 1")

    findings = (
        _brute_force_findings(events, burst_threshold, window_seconds)
        + _suspicious_user_agent_findings(events)
        + _ip_pattern_findings(events)
    )
    severity_rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
    findings.sort(
        key=lambda finding: (
            severity_rank[finding.severity],
            -finding.count,
            finding.src_ip,
            finding.rule_id,
        )
    )

    source_counts = Counter(event.source for event in events)
    source_breakdown = {
        source: source_counts[source]
        for source in ("auth", "nginx", "firewall")
    }

    severity_counts = Counter(finding.severity for finding in findings)
    severity_summary = {
        severity: severity_counts[severity]
        for severity in ("HIGH", "MEDIUM", "LOW")
    }

    ip_counts = Counter(event.src_ip for event in events)
    top_ips = [
        IPCount(src_ip=src_ip, count=count)
        for src_ip, count in sorted(
            ip_counts.items(), key=lambda item: (-item[1], item[0])
        )[:10]
    ]

    timeline_counts: Dict[datetime, int] = Counter()
    for event in events:
        minute = _timestamp_key(event.timestamp).replace(second=0, microsecond=0)
        timeline_counts[minute] += 1
    timeline = [
        TimelinePoint(timestamp=timestamp, count=count)
        for timestamp, count in sorted(timeline_counts.items())
    ]

    return AnalysisReport(
        generated_at=datetime.now(),
        total_lines=total_lines,
        parsed_events=len(events),
        skipped_lines=skipped_lines,
        source_breakdown=source_breakdown,
        severity_counts=severity_summary,
        findings=findings,
        top_ips=top_ips,
        timeline=timeline,
    )
