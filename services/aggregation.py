"""Federated aggregation algorithms: FedAvg and Multi-Krum."""
import numpy as np
from typing import List, Tuple


def fedavg(weights_list: List[np.ndarray], sample_counts: List[int]) -> np.ndarray:
    """
    Federated Averaging (McMahan et al., 2017).
    Weighted average by number of local samples.
    """
    total = sum(sample_counts)
    if total == 0:
        return np.mean(weights_list, axis=0)
    aggregated = np.zeros_like(weights_list[0], dtype=np.float64)
    for w, n in zip(weights_list, sample_counts):
        aggregated += (n / total) * w
    return aggregated


def multi_krum(weights_list: List[np.ndarray], f: int = 1) -> np.ndarray:
    """
    Multi-Krum (Blanchard et al., 2017) – Byzantine-robust aggregation.
    Select m = n - f - 2 weights with smallest sum of distances to neighbors.
    f = number of assumed Byzantine/malicious clients.
    """
    n = len(weights_list)
    if n <= 2:
        return np.mean(weights_list, axis=0)

    m = max(1, n - f - 2)

    # Pairwise distances
    distances = np.zeros((n, n))
    for i in range(n):
        for j in range(i + 1, n):
            d = np.linalg.norm(weights_list[i] - weights_list[j]) ** 2
            distances[i][j] = d
            distances[j][i] = d

    # Krum scores: sum of (n-f-2) smallest neighbor distances
    scores = []
    for i in range(n):
        row = sorted([distances[i][j] for j in range(n) if j != i])
        scores.append(sum(row[: n - f - 2]))

    # Select top-m by lowest score
    selected = sorted(range(n), key=lambda i: scores[i])[:m]
    return np.mean([weights_list[i] for i in selected], axis=0)


def aggregate(
    weights_list: List[np.ndarray],
    sample_counts: List[int],
    method: str = "fedavg+krum",
) -> Tuple[np.ndarray, str]:
    """
    Dual aggregation: FedAvg then Multi-Krum blend.
    Returns (aggregated_weights, method_label).
    """
    if not weights_list:
        raise ValueError("No weights to aggregate.")

    if len(weights_list) == 1:
        return weights_list[0].copy(), "single_client"

    avg = fedavg(weights_list, sample_counts)

    if len(weights_list) >= 3 and method in ("fedavg+krum", "krum"):
        krum = multi_krum(weights_list)
        blended = 0.6 * avg + 0.4 * krum
        return blended, "fedavg+krum"

    return avg, "fedavg"
