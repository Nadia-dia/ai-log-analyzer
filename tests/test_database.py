import pytest
import pandas as pd
from datetime import datetime
from database import (
    init_db, save_session, save_events, get_stats, get_events, get_timeline,
    create_user, get_user_by_id, get_user_by_email, get_user_sessions,
)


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


def test_create_user_returns_positive_int(db):
    uid = create_user("alice@example.com", "hashed_pw", db_path=db)
    assert isinstance(uid, int)
    assert uid >= 1


def test_get_user_by_email_returns_dict(db):
    create_user("bob@example.com", "hashed_pw", db_path=db)
    user = get_user_by_email("bob@example.com", db_path=db)
    assert user is not None
    assert user["email"] == "bob@example.com"
    assert "id" in user
    assert "password_hash" in user


def test_get_user_by_email_unknown_returns_none(db):
    assert get_user_by_email("nobody@example.com", db_path=db) is None


def test_get_user_by_id_returns_dict(db):
    uid = create_user("carol@example.com", "hashed_pw", db_path=db)
    user = get_user_by_id(uid, db_path=db)
    assert user is not None
    assert user["email"] == "carol@example.com"


def test_get_user_by_id_unknown_returns_none(db):
    assert get_user_by_id(9999, db_path=db) is None


def test_save_session_with_user_id(db):
    uid = create_user("dave@example.com", "hashed_pw", db_path=db)
    sid = save_session("auth.log", 100, 5, db_path=db, user_id=uid)
    assert sid >= 1


def test_get_user_sessions_returns_list(db):
    uid = create_user("eve@example.com", "hashed_pw", db_path=db)
    save_session("a.log", 50, 3, db_path=db, user_id=uid)
    save_session("b.log", 80, 7, db_path=db, user_id=uid)
    sessions = get_user_sessions(uid, db_path=db)
    assert len(sessions) == 2
    assert sessions[0]["filename"] in ("a.log", "b.log")
    assert "anomaly_rate" in sessions[0]
    assert "id" in sessions[0]


def test_get_user_sessions_excludes_other_users(db):
    uid1 = create_user("user1@example.com", "pw", db_path=db)
    uid2 = create_user("user2@example.com", "pw", db_path=db)
    save_session("user1.log", 10, 1, db_path=db, user_id=uid1)
    save_session("user2.log", 20, 2, db_path=db, user_id=uid2)
    assert len(get_user_sessions(uid1, db_path=db)) == 1
    assert len(get_user_sessions(uid2, db_path=db)) == 1


def test_create_user_duplicate_email_returns_none(db):
    create_user("dup@example.com", "pw", db_path=db)
    result = create_user("dup@example.com", "pw", db_path=db)
    assert result is None
