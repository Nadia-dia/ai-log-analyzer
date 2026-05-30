import pytest
from parser import parse_log_file, LogEvent

AUTH_LOG = """\
May 23 03:14:22 myhost sshd[12345]: Failed password for root from 192.168.1.5 port 22 ssh2
May 23 03:14:25 myhost sshd[12346]: Accepted password for alice from 10.0.0.1 port 22 ssh2
May 23 03:14:30 myhost sudo[12347]: bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/bash
May 23 03:14:31 myhost sudo[12348]: pam_unix(sudo:session): session opened for user root by bob(uid=1000)
May 23 10:22:11 myhost CRON[99]: (root) CMD (/usr/bin/cleanup.sh)
not a valid log line
"""


def test_parse_returns_list():
    assert isinstance(parse_log_file(AUTH_LOG), list)


def test_skips_invalid_lines():
    events = parse_log_file(AUTH_LOG)
    assert len(events) == 5


def test_failed_login_classification():
    events = parse_log_file(AUTH_LOG)
    assert events[0].event_type == "failed_login"


def test_failed_login_ip():
    events = parse_log_file(AUTH_LOG)
    assert events[0].source_ip == "192.168.1.5"


def test_failed_login_username():
    events = parse_log_file(AUTH_LOG)
    assert events[0].username == "root"


def test_successful_login_classification():
    events = parse_log_file(AUTH_LOG)
    assert events[1].event_type == "successful_login"


def test_successful_login_username():
    events = parse_log_file(AUTH_LOG)
    assert events[1].username == "alice"


def test_sudo_attempt_classification():
    events = parse_log_file(AUTH_LOG)
    assert events[2].event_type == "sudo_attempt"


def test_sudo_success_classification():
    events = parse_log_file(AUTH_LOG)
    assert events[3].event_type == "sudo_success"


def test_empty_file_returns_empty_list():
    assert parse_log_file("") == []


def test_timestamp_parsed():
    events = parse_log_file(AUTH_LOG)
    ts = events[0].timestamp
    assert ts is not None
    assert ts.month == 5
    assert ts.day == 23
    assert ts.hour == 3
    assert ts.minute == 14


def test_pid_parsed():
    events = parse_log_file(AUTH_LOG)
    assert events[0].pid == 12345


def test_service_event_classification():
    events = parse_log_file(AUTH_LOG)
    assert events[4].event_type == "service_event"
