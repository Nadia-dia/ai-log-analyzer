import sqlite3
from datetime import datetime, timezone
import pandas as pd

DB_PATH = "logs.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT,
    analyzed_at DATETIME,
    total_events INTEGER,
    anomaly_count INTEGER
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id INTEGER,
    timestamp DATETIME,
    source_ip TEXT,
    username TEXT,
    process TEXT,
    message TEXT,
    anomaly_score REAL,
    is_anomaly INTEGER
);
"""


def _path(db_path):
    return db_path if db_path is not None else DB_PATH


def init_db(db_path=None) -> None:
    with sqlite3.connect(_path(db_path)) as conn:
        conn.executescript(_SCHEMA)


def save_session(filename: str, total_events: int, anomaly_count: int, db_path=None) -> int:
    with sqlite3.connect(_path(db_path)) as conn:
        cur = conn.execute(
            "INSERT INTO sessions (filename, analyzed_at, total_events, anomaly_count) VALUES (?, ?, ?, ?)",
            (filename, datetime.now(timezone.utc).isoformat(), total_events, anomaly_count),
        )
        return cur.lastrowid


def save_events(session_id: int, result_df: pd.DataFrame, db_path=None) -> None:
    rows = []
    for _, row in result_df.iterrows():
        ts = row["window"]
        ts_str = ts.isoformat() if hasattr(ts, "isoformat") else str(ts)
        rows.append((
            session_id,
            ts_str,
            row["source_ip"],
            row["username"],
            "",
            f"Events: {int(row['event_frequency'])} | Failed logins: {int(row['failed_login_count'])}",
            float(row["anomaly_score"]),
            int(row["is_anomaly"]),
        ))
    with sqlite3.connect(_path(db_path)) as conn:
        conn.executemany(
            "INSERT INTO events (session_id, timestamp, source_ip, username, process, message, anomaly_score, is_anomaly) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )


def get_stats(session_id: int, db_path=None) -> dict:
    with sqlite3.connect(_path(db_path)) as conn:
        row = conn.execute(
            "SELECT filename, analyzed_at, total_events, anomaly_count FROM sessions WHERE id = ?",
            (session_id,),
        ).fetchone()
        if not row:
            return {}
        filename, analyzed_at, total_events, anomaly_count = row
        top_ip_row = conn.execute(
            "SELECT source_ip FROM events WHERE session_id = ? AND is_anomaly = 1 "
            "GROUP BY source_ip ORDER BY COUNT(*) DESC LIMIT 1",
            (session_id,),
        ).fetchone()
    return {
        "filename": filename,
        "analyzed_at": analyzed_at,
        "total_events": total_events,
        "anomaly_count": anomaly_count,
        "anomaly_rate": round(anomaly_count / max(total_events, 1) * 100, 2),
        "top_suspect_ip": top_ip_row[0] if top_ip_row else None,
    }


def get_events(session_id: int, page: int = 1, per_page: int = 50, db_path=None) -> dict:
    offset = (page - 1) * per_page
    with sqlite3.connect(_path(db_path)) as conn:
        rows = conn.execute(
            "SELECT timestamp, source_ip, username, message, anomaly_score FROM events "
            "WHERE session_id = ? ORDER BY anomaly_score DESC LIMIT ? OFFSET ?",
            (session_id, per_page, offset),
        ).fetchall()
        total = conn.execute(
            "SELECT COUNT(*) FROM events WHERE session_id = ?", (session_id,)
        ).fetchone()[0]
    return {
        "events": [
            {"timestamp": r[0], "source_ip": r[1], "username": r[2], "message": r[3], "anomaly_score": round(r[4], 3)}
            for r in rows
        ],
        "total": total,
        "page": page,
        "per_page": per_page,
    }


def get_timeline(session_id: int, db_path=None) -> list:
    with sqlite3.connect(_path(db_path)) as conn:
        rows = conn.execute(
            "SELECT timestamp, anomaly_score, is_anomaly FROM events WHERE session_id = ? ORDER BY timestamp",
            (session_id,),
        ).fetchall()
    return [{"timestamp": r[0], "score": round(r[1], 3), "is_anomaly": r[2]} for r in rows]
