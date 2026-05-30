import pytest
from datetime import datetime
from parser import LogEvent
from features import build_feature_matrix, get_feature_columns

TS_BASE = datetime(2026, 5, 23, 3, 0, 0)
TS_NIGHT = datetime(2026, 5, 23, 2, 30, 0)
TS_DAY = datetime(2026, 5, 23, 10, 0, 0)


def make_event(event_type, ts, ip="10.0.0.1", user="root", process="sshd"):
    return LogEvent(
        timestamp=ts,
        hostname="host",
        process=process,
        pid=None,
        message="",
        source_ip=ip,
        username=user,
        event_type=event_type,
    )


def test_empty_events_returns_empty_df():
    df = build_feature_matrix([])
    assert df.empty


def test_events_with_no_timestamps_returns_empty():
    e = make_event("failed_login", None)
    df = build_feature_matrix([e])
    assert df.empty


def test_feature_columns_present():
    events = [make_event("failed_login", TS_BASE) for _ in range(3)]
    df = build_feature_matrix(events)
    for col in get_feature_columns():
        assert col in df.columns, f"Missing column: {col}"


def test_failed_login_count():
    events = [make_event("failed_login", TS_BASE) for _ in range(5)]
    df = build_feature_matrix(events)
    assert df.iloc[0]["failed_login_count"] == 5


def test_event_frequency():
    events = [make_event("failed_login", TS_BASE) for _ in range(3)]
    df = build_feature_matrix(events)
    assert df.iloc[0]["event_frequency"] == 3


def test_success_failure_ratio_with_no_success():
    events = [make_event("failed_login", TS_BASE) for _ in range(4)]
    df = build_feature_matrix(events)
    # 0 successes / (4 failures + 1) = 0.0
    assert df.iloc[0]["success_failure_ratio"] == pytest.approx(0.0)


def test_success_failure_ratio_with_success():
    events = [
        make_event("failed_login", TS_BASE),
        make_event("successful_login", TS_BASE),
    ]
    df = build_feature_matrix(events)
    # 1 success / (1 failure + 1) = 0.5
    assert df.iloc[0]["success_failure_ratio"] == pytest.approx(0.5)


def test_night_activity_flag_on():
    events = [make_event("failed_login", TS_NIGHT, ip="1.1.1.1")]
    df = build_feature_matrix(events)
    assert df.iloc[0]["night_activity"] == 1


def test_night_activity_flag_off():
    events = [make_event("failed_login", TS_DAY, ip="2.2.2.2")]
    df = build_feature_matrix(events)
    assert df.iloc[0]["night_activity"] == 0


def test_sudo_escalation_on():
    events = [
        make_event("sudo_attempt", TS_BASE),
        make_event("sudo_success", TS_BASE),
    ]
    df = build_feature_matrix(events)
    assert df.iloc[0]["sudo_escalation"] == 1


def test_sudo_escalation_off_without_success():
    events = [make_event("sudo_attempt", TS_BASE)]
    df = build_feature_matrix(events)
    assert df.iloc[0]["sudo_escalation"] == 0


def test_unique_usernames_counts_distinct():
    events = [
        make_event("failed_login", TS_BASE, ip="5.5.5.5", user="root"),
        make_event("failed_login", TS_BASE, ip="5.5.5.5", user="admin"),
        make_event("failed_login", TS_BASE, ip="5.5.5.5", user="ubuntu"),
    ]
    df = build_feature_matrix(events)
    assert df.iloc[0]["unique_usernames"] == 3


def test_process_diversity():
    events = [
        make_event("failed_login", TS_BASE, process="sshd"),
        make_event("service_event", TS_BASE, process="cron"),
        make_event("service_event", TS_BASE, process="cron"),
    ]
    df = build_feature_matrix(events)
    assert df.iloc[0]["process_diversity"] == 2


def test_windows_grouped_by_5min():
    ts_win1 = datetime(2026, 5, 23, 3, 0, 0)
    ts_win2 = datetime(2026, 5, 23, 3, 6, 0)
    events = [
        make_event("failed_login", ts_win1, ip="1.1.1.1"),
        make_event("failed_login", ts_win2, ip="1.1.1.1"),
    ]
    df = build_feature_matrix(events)
    assert len(df) == 2
