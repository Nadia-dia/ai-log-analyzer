import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from features import get_feature_columns


def run_isolation_forest(feature_df: pd.DataFrame, contamination: float = 0.05) -> pd.DataFrame:
    if feature_df.empty:
        return feature_df.copy()

    cols = get_feature_columns()
    X = feature_df[cols].values

    n = len(X)
    if n < 2:
        result = feature_df.copy()
        result["anomaly_score"] = 0.5
        result["is_anomaly"] = 0
        return result

    effective_contamination = min(contamination, (n - 1) / n)
    clf = IsolationForest(n_estimators=100, contamination=effective_contamination, random_state=42)
    clf.fit(X)

    raw_scores = clf.score_samples(X)
    predictions = clf.predict(X)

    lo, hi = raw_scores.min(), raw_scores.max()
    normalized = (hi - raw_scores) / (hi - lo) if hi != lo else np.zeros(n)

    result = feature_df.copy()
    result["anomaly_score"] = normalized
    result["is_anomaly"] = (predictions == -1).astype(int)
    return result
