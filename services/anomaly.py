"""Anomaly detection service using Isolation Forest + Z-score."""
import numpy as np
from sklearn.ensemble import IsolationForest
from typing import List, Tuple
from core.config import ANOMALY_THRESHOLD, ISOLATION_CONTAMINATION


def zscore_filter(weights_list: List[np.ndarray], threshold: float = ANOMALY_THRESHOLD) -> Tuple[List[int], List[int]]:
    """Return (clean_indices, anomalous_indices) using Z-score on weight norms."""
    if len(weights_list) < 2:
        return list(range(len(weights_list))), []

    norms = np.array([np.linalg.norm(w) for w in weights_list])
    mean, std = norms.mean(), norms.std()
    if std < 1e-9:
        return list(range(len(weights_list))), []

    z_scores = np.abs((norms - mean) / std)
    clean = [i for i, z in enumerate(z_scores) if z <= threshold]
    anomalous = [i for i, z in enumerate(z_scores) if z > threshold]
    return clean, anomalous


def isolation_forest_filter(weights_list: List[np.ndarray]) -> Tuple[List[int], List[int]]:
    """Return (clean_indices, anomalous_indices) using Isolation Forest."""
    if len(weights_list) < 3:
        return list(range(len(weights_list))), []

    # Use weight norms + mean + std as features
    features = np.array([
        [np.linalg.norm(w), np.mean(w), np.std(w), np.min(w), np.max(w)]
        for w in weights_list
    ])

    clf = IsolationForest(contamination=ISOLATION_CONTAMINATION, random_state=42)
    preds = clf.fit_predict(features)  # 1 = inlier, -1 = outlier

    clean = [i for i, p in enumerate(preds) if p == 1]
    anomalous = [i for i, p in enumerate(preds) if p == -1]
    return clean, anomalous


def detect_anomalies(weights_list: List[np.ndarray]) -> Tuple[List[int], List[int], str]:
    """
    Combined anomaly detection.
    Returns (clean_indices, anomalous_indices, method_used).
    """
    if len(weights_list) < 3:
        clean, anomalous = zscore_filter(weights_list)
        return clean, anomalous, "zscore"

    # Run both and take union of anomalous detections
    clean_z, anom_z = zscore_filter(weights_list)
    clean_if, anom_if = isolation_forest_filter(weights_list)

    anomalous_set = set(anom_z) | set(anom_if)
    clean = [i for i in range(len(weights_list)) if i not in anomalous_set]
    return clean, list(anomalous_set), "isolation_forest+zscore"
