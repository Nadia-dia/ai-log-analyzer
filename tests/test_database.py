import pytest
import pandas as pd
from datetime import datetime
from database import init_db, save_session, save_events, get_stats, get_events, get_timeline


@pytest.fixture
def db(tmp_path):
    path = str(tmp_path / "test.db")
    init_db(path)
    return path


def make_result_df(n: int = 1) -> pd.DataFrame:
    rows = []
    for i in range(n):
        rows.append({
            "window": datetime(2026, 5, 23, 3, i * 5, 0),
            "source_ip": f"192.168.1.{i + 1}",
            "username": "root",
            "failed_login_count": 10 + i,
            "success_failure_ratio": 0.0,
            "unique_usernames": 1,
            "night_activity": 1,
            "process_diversity": 1,
            "event_frequency": 12 + i,
            "sudo_escalation": 0,
            "anomaly_score": 0.9 - i * 0.1,
            "is_anomaly": 1,
        })
    return pd.DataFrame(rows)


def test_save_session_returns_positive_int(db):
    sid = save_session("auth.log", 100, 5, db_path=db)
    assert isinstance(sid, int)
    assert sid >= 1


def test_get_stats_total_events(db):
    sid = save_session("auth.log", 200, 10, db_path=db)
    stats = get_stats(sid, db_path=db)
    assert stats["total_events"] == 200


def test_get_stats_anomaly_count(db):
    sid = save_session("auth.log", 200, 10, db_path=db)
    stats = get_stats(sid, db_path=db)
    assert stats["anomaly_count"] == 10


def test_get_stats_anomaly_rate(db):
    sid = save_session("auth.log", 200, 10, db_path=db)
    stats = get_stats(sid, db_path=db)
    assert stats["anomaly_rate"] == pytest.approx(5.0)


def test_get_stats_filename(db):
    sid = save_session("syslog", 50, 2, db_path=db)
    stats = get_stats(sid, db_path=db)
    assert stats["filename"] == "syslog"


def test_get_stats_unknown_session_returns_empty(db):
    assert get_stats(9999, db_path=db) == {}


def test_save_events_stores_rows(db):
    sid = save_session("auth.log", 1, 1, db_path=db)
    save_events(sid, make_result_df(3), db_path=db)
    result = get_events(sid, page=1, per_page=50, db_path=db)
    assert result["total"] == 3


def test_get_events_sorted_by_score_desc(db):
    sid = save_session("auth.log", 3, 3, db_path=db)
    save_events(sid, make_result_df(3), db_path=db)
    result = get_events(sid, db_path=db)
    scores = [e["anomaly_score"] for e in result["events"]]
    assert scores == sorted(scores, reverse=True)


def test_get_events_pagination(db):
    sid = save_session("auth.log", 5, 5, db_path=db)
    save_events(sid, make_result_df(5), db_path=db)
    p1 = get_events(sid, page=1, per_page=3, db_path=db)
    p2 = get_events(sid, page=2, per_page=3, db_path=db)
    assert len(p1["events"]) == 3
    assert len(p2["events"]) == 2
    assert p1["total"] == 5


def test_get_timeline_returns_list(db):
    sid = save_session("auth.log", 2, 1, db_path=db)
    save_events(sid, make_result_df(2), db_path=db)
    tl = get_timeline(sid, db_path=db)
    assert isinstance(tl, list)
    assert len(tl) == 2
    assert "timestamp" in tl[0]
    assert "score" in tl[0]


def test_top_suspect_ip_in_stats(db):
    sid = save_session("auth.log", 3, 3, db_path=db)
    save_events(sid, make_result_df(3), db_path=db)
    stats = get_stats(sid, db_path=db)
    assert stats["top_suspect_ip"] is not None
