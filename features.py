import pandas as pd
from parser import LogEvent

FEATURE_COLS = [
    "failed_login_count",
    "success_failure_ratio",
    "unique_usernames",
    "night_activity",
    "process_diversity",
    "event_frequency",
    "sudo_escalation",
]


def get_feature_columns() -> list[str]:
    return FEATURE_COLS


def build_feature_matrix(events: list[LogEvent], window_minutes: int = 5) -> pd.DataFrame:
    rows = [
        {
            "timestamp": e.timestamp,
            "source_ip": e.source_ip or "unknown",
            "username": e.username or "unknown",
            "event_type": e.event_type,
            "process": e.process,
        }
        for e in events
        if e.timestamp is not None
    ]
    if not rows:
        return pd.DataFrame()

    df = pd.DataFrame(rows)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["window"] = df["timestamp"].dt.floor(f"{window_minutes}min")

    features = []
    for (window, ip), group in df.groupby(["window", "source_ip"]):
        failed = (group["event_type"] == "failed_login").sum()
        success = (group["event_type"] == "successful_login").sum()
        sudo_attempt = (group["event_type"] == "sudo_attempt").sum()
        sudo_success = (group["event_type"] == "sudo_success").sum()

        features.append({
            "window": window,
            "source_ip": ip,
            "username": group["username"].mode()[0],
            "failed_login_count": int(failed),
            "success_failure_ratio": float(success) / (int(failed) + 1),
            "unique_usernames": int(group["username"].nunique()),
            "night_activity": 1 if 0 <= window.hour < 6 else 0,
            "process_diversity": int(group["process"].nunique()),
            "event_frequency": len(group),
            "sudo_escalation": 1 if (sudo_attempt > 0 and sudo_success > 0) else 0,
        })

    return pd.DataFrame(features)
