import ipaddress
import re
from datetime import datetime
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

from app.models import NormalizedEvent


SYSLOG_TIMESTAMP = r"(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
AUTH_HEADER_RE = re.compile(
    rf"^{SYSLOG_TIMESTAMP}\s+\S+\s+sshd(?:\[\d+\])?:\s*(?P<message>.*)$"
)
AUTH_FAILED_RE = re.compile(
    r"^Failed password for (?:invalid user )?(?P<user>\S+) from "
    r"(?P<src_ip>\S+)(?: port \d+)?(?:\s|$)"
)
AUTH_ACCEPTED_RE = re.compile(
    r"^Accepted password for (?P<user>\S+) from "
    r"(?P<src_ip>\S+)(?: port \d+)?(?:\s|$)"
)
AUTH_INVALID_USER_RE = re.compile(
    r"^Invalid user (?P<user>\S+) from (?P<src_ip>\S+)(?: port \d+)?(?:\s|$)"
)
NGINX_RE = re.compile(
    r'^(?P<src_ip>\S+) \S+ (?P<user>\S+) '
    r'\[(?P<timestamp>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<target>\S+) HTTP/\d\.\d" '
    r'(?P<status>[1-5]\d{2}) \S+ "[^"]*" "(?P<user_agent>[^"]*)"$'
)
FIREWALL_HEADER_RE = re.compile(rf"^{SYSLOG_TIMESTAMP}\s+\S+\s+")
FIREWALL_ACTION_RE = re.compile(
    r"\b(?:UFW\s+(?P<ufw_action>DROP|BLOCK)|(?P<action>DROP|BLOCK))\b",
    re.IGNORECASE,
)
FIREWALL_SRC_RE = re.compile(r"(?:^|\s)SRC=(?P<src_ip>[0-9A-Fa-f:.]+)(?=\s|$)")


def _parse_syslog_timestamp(value: str, year: int) -> Optional[datetime]:
    try:
        return datetime.strptime(f"{year} {value}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def _normalize_ip(value: str) -> Optional[str]:
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _parse_auth_line(line: str, year: int) -> Optional[NormalizedEvent]:
    header = AUTH_HEADER_RE.match(line)
    if header is None:
        return None

    for pattern, action in (
        (AUTH_FAILED_RE, "ssh_failed"),
        (AUTH_ACCEPTED_RE, "ssh_accepted"),
        (AUTH_INVALID_USER_RE, "invalid_user"),
    ):
        match = pattern.match(header.group("message"))
        if match is None:
            continue
        timestamp = _parse_syslog_timestamp(header.group("timestamp"), year)
        src_ip = _normalize_ip(match.group("src_ip"))
        if timestamp is None or src_ip is None:
            return None
        return NormalizedEvent(
            timestamp=timestamp,
            source="auth",
            src_ip=src_ip,
            action=action,
            user=match.group("user"),
            path=None,
            status_code=None,
            user_agent=None,
            raw=line,
        )
    return None


def _parse_nginx_line(line: str) -> Optional[NormalizedEvent]:
    match = NGINX_RE.match(line)
    if match is None:
        return None
    src_ip = _normalize_ip(match.group("src_ip"))
    if src_ip is None:
        return None
    try:
        timestamp = datetime.strptime(
            match.group("timestamp"), "%d/%b/%Y:%H:%M:%S %z"
        )
        status_code = int(match.group("status"))
        path = urlsplit(match.group("target")).path
    except ValueError:
        return None
    return NormalizedEvent(
        timestamp=timestamp,
        source="nginx",
        src_ip=src_ip,
        action=match.group("method"),
        user=None if match.group("user") == "-" else match.group("user"),
        path=path,
        status_code=status_code,
        user_agent=match.group("user_agent"),
        raw=line,
    )


def _parse_firewall_line(line: str, year: int) -> Optional[NormalizedEvent]:
    header = FIREWALL_HEADER_RE.match(line)
    if header is None:
        return None
    action_match = FIREWALL_ACTION_RE.search(line)
    source_match = FIREWALL_SRC_RE.search(line)
    if action_match is None or source_match is None:
        return None
    timestamp = _parse_syslog_timestamp(header.group("timestamp"), year)
    src_ip = _normalize_ip(source_match.group("src_ip"))
    if timestamp is None or src_ip is None:
        return None
    action = action_match.group("ufw_action") or action_match.group("action")
    return NormalizedEvent(
        timestamp=timestamp,
        source="firewall",
        src_ip=src_ip,
        action=action.upper(),
        user=None,
        path=None,
        status_code=None,
        user_agent=None,
        raw=line,
    )


def parse_logs(log_text: str) -> Tuple[List[NormalizedEvent], int]:
    events: List[NormalizedEvent] = []
    skipped_lines = 0
    current_year = datetime.now().year

    for line in log_text.splitlines():
        if not line.strip():
            skipped_lines += 1
            continue
        event = (
            _parse_auth_line(line, current_year)
            or _parse_nginx_line(line)
            or _parse_firewall_line(line, current_year)
        )
        if event is None:
            skipped_lines += 1
        else:
            events.append(event)

    return events, skipped_lines
