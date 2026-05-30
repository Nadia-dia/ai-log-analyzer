import re
from dataclasses import dataclass
from datetime import datetime
from typing import Optional

CURRENT_YEAR = datetime.now().year

SYSLOG_RE = re.compile(
    r"^(\w{3})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+"
    r"(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.+)$"
)
IP_RE = re.compile(r"from (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})")
FAILED_USER_RE = re.compile(r"(?:Failed \w+ for (?:invalid user )?|Invalid user )(\S+)")
ACCEPTED_USER_RE = re.compile(r"Accepted \w+ for (\S+)")
SUDO_ACTOR_RE = re.compile(r"^(\S+)\s*:")


@dataclass
class LogEvent:
    timestamp: Optional[datetime]
    hostname: str
    process: str
    pid: Optional[int]
    message: str
    source_ip: Optional[str]
    username: Optional[str]
    event_type: str


def _classify(process: str, message: str) -> str:
    msg = message.lower()
    proc = process.lower()
    if "failed password" in msg or "invalid user" in msg or "authentication failure" in msg:
        return "failed_login"
    if "accepted password" in msg or "accepted publickey" in msg:
        return "successful_login"
    if "sudo" in proc and "command=" in msg:
        return "sudo_attempt"
    if "sudo" in proc and "session opened for user" in msg:
        return "sudo_success"
    if "kernel" in proc:
        return "kernel_event"
    return "service_event"


def _extract_ip(message: str) -> Optional[str]:
    m = IP_RE.search(message)
    return m.group(1) if m else None


def _extract_username(event_type: str, message: str) -> Optional[str]:
    if event_type == "failed_login":
        m = FAILED_USER_RE.search(message)
        return m.group(1) if m else None
    if event_type == "successful_login":
        m = ACCEPTED_USER_RE.search(message)
        return m.group(1) if m else None
    if event_type == "sudo_attempt":
        m = SUDO_ACTOR_RE.match(message.strip())
        return m.group(1) if m else None
    return None


def _parse_ts(month: str, day: str, time_str: str) -> Optional[datetime]:
    try:
        return datetime.strptime(f"{CURRENT_YEAR} {month} {day} {time_str}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def parse_log_file(content: str) -> list[LogEvent]:
    events = []
    for line in content.splitlines():
        line = line.strip()
        if not line:
            continue
        m = SYSLOG_RE.match(line)
        if not m:
            continue
        month, day, time_str, hostname, process, pid_str, message = m.groups()
        event_type = _classify(process, message)
        events.append(LogEvent(
            timestamp=_parse_ts(month, day, time_str),
            hostname=hostname,
            process=process,
            pid=int(pid_str) if pid_str else None,
            message=message,
            source_ip=_extract_ip(message),
            username=_extract_username(event_type, message),
            event_type=event_type,
        ))
    return events
