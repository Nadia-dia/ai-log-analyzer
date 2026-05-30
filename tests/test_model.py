import pytest
import pandas as pd
import numpy as np
from datetime import datetime
from model import run_isolation_forest

RNG = np.random.default_rng(42)


def make_feature_df(n: int = 60) -> pd.DataFrame:
    return pd.DataFrame({
        "window": [datetime(2026, 5, 23, 10, i % 60, 0) for i in range(n)],
        "source_ip": [f"10.0.0.{(i % 10) + 1}" for i in range(n)],
        "username": ["user"] * n,
        "failed_login_count": RNG.integers(0, 5, n).tolist(),
        "success_failure_ratio": RNG.uniform(0.0, 2.0, n).tolist(),
        "unique_usernames": RNG.integers(1, 4, n).tolist(),
        "night_activity": RNG.integers(0, 2, n).tolist(),
        "process_diversity": RNG.integers(1, 5, n).tolist(),
        "event_frequency": RNG.integers(1, 20, n).tolist(),
        "sudo_escalation": RNG.integers(0, 2, n).tolist(),
    })


def test_returns_anomaly_score_column():
    result = run_isolation_forest(make_feature_df())
    assert "anomaly_score" in result.columns


def test_returns_is_anomaly_column():
    result = run_isolation_forest(make_feature_df())
    assert "is_anomaly" in result.columns


def test_anomaly_score_in_range():
    result = run_isolation_forest(make_feature_df())
    assert result["anomaly_score"].between(0.0, 1.0).all()


def test_is_anomaly_binary():
    result = run_isolation_forest(make_feature_df())
    assert set(result["is_anomaly"].unique()).issubset({0, 1})


def test_empty_df_returns_empty():
    result = run_isolation_forest(pd.DataFrame())
    assert result.empty


def test_single_row_returns_score():
    df = make_feature_df(1)
    result = run_isolation_forest(df)
    assert len(result) == 1
    assert "anomaly_score" in result.columns


def test_contamination_affects_anomaly_count():
    df = make_feature_df(100)
    low = run_isolation_forest(df.copy(), contamination=0.05)
    high = run_isolation_forest(df.copy(), contamination=0.20)
    assert high["is_anomaly"].sum() > low["is_anomaly"].sum()


def test_original_columns_preserved():
    df = make_feature_df(30)
    result = run_isolation_forest(df)
    assert "window" in result.columns
    assert "source_ip" in result.columns
