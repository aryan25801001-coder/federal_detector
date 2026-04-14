"""
Federated Learning engine — orchestrates rounds, clients, training simulation.
"""
import asyncio
import json
import logging
import pickle
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.datasets import make_classification
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score

from core.config import FEATURES, STORAGE_DIR, MIN_CLIENTS_FOR_ROUND
from services.aggregation import aggregate
from services.anomaly import detect_anomalies

logger = logging.getLogger("fl_engine")

# ─────────────────────────────────────────────────────────────────────────────
# In-memory state (replaced by DB in prod)
# ─────────────────────────────────────────────────────────────────────────────
clients: Dict[str, Dict] = {}          # client_id -> metadata
pending_weights: List[Dict] = []       # submitted but not yet aggregated
global_model_weights: Optional[np.ndarray] = None
global_model_version: int = 0
round_history: List[Dict] = []         # accuracy / stats per round
security_events: List[Dict] = []       # anomaly log
telemetry_state: Dict[str, Any] = {}   # latest simulated telemetry

# WebSocket broadcast callback (set by main.py)
_broadcast_fn = None


def set_broadcast(fn):
    global _broadcast_fn
    _broadcast_fn = fn


async def broadcast(event_type: str, data: dict):
    if _broadcast_fn:
        payload = json.dumps({"type": event_type, "data": data, "ts": datetime.utcnow().isoformat()})
        await _broadcast_fn(payload)


# ─────────────────────────────────────────────────────────────────────────────
# Client management
# ─────────────────────────────────────────────────────────────────────────────

def register_client(client_name: str, region: str = "unknown") -> Dict:
    cid = str(uuid.uuid4())[:8]
    clients[cid] = {
        "id": cid,
        "name": client_name,
        "region": region,
        "registered_at": datetime.utcnow().isoformat(),
        "rounds_participated": 0,
        "status": "idle",
        "is_malicious": False,
        "contributions": 0,
    }
    logger.info(f"Client registered: {cid} ({client_name})")
    return clients[cid]


def get_all_clients() -> List[Dict]:
    return list(clients.values())


def get_active_clients() -> List[Dict]:
    return [c for c in clients.values() if c["status"] in ("training", "idle")]


def get_malicious_clients() -> List[Dict]:
    return [c for c in clients.values() if c["is_malicious"]]


# ─────────────────────────────────────────────────────────────────────────────
# Local training simulation
# ─────────────────────────────────────────────────────────────────────────────

def _simulate_telemetry(client_id: str, malicious: bool = False) -> Dict:
    rng = np.random.default_rng(int(time.time() * 1000) % (2**31))
    if malicious:
        return {
            "latency_ms": float(rng.uniform(400, 1000)),
            "jitter_ms": float(rng.uniform(80, 200)),
            "packet_loss_pct": float(rng.uniform(20, 60)),
            "rsrp_dbm": float(rng.uniform(-140, -120)),
            "ue_load_pct": float(rng.uniform(85, 100)),
        }
    return {
        "latency_ms": float(rng.uniform(5, 80)),
        "jitter_ms": float(rng.uniform(1, 20)),
        "packet_loss_pct": float(rng.uniform(0, 5)),
        "rsrp_dbm": float(rng.uniform(-105, -70)),
        "ue_load_pct": float(rng.uniform(10, 70)),
    }


def _local_train(client_id: str, malicious: bool = False, n_samples: int = 200) -> Dict:
    """Simulate local Logistic Regression training and return weights."""
    rng = np.random.default_rng(hash(client_id) % (2**31))

    X, y = make_classification(
        n_samples=n_samples,
        n_features=5,
        n_informative=4,
        n_redundant=1,
        random_state=int(rng.integers(0, 9999)),
    )

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    # Inject poisoned weights for malicious clients
    if malicious:
        weights = rng.uniform(10, 50, size=5).astype(np.float32)
        bias = rng.uniform(10, 20, size=(1,)).astype(np.float32)
        weights = np.concatenate([weights, bias])
    else:
        # Use global model if available, else start fresh
        warm = None
        if global_model_weights is not None:
            warm = global_model_weights[:-1].reshape(1, -1)

        model = LogisticRegression(max_iter=200, warm_start=False)
        if warm is not None:
            model.fit(X_scaled, y)
            model.coef_[0] = (model.coef_[0] * 0.5 + warm[0] * 0.5)
        else:
            model.fit(X_scaled, y)

        y_pred = model.predict(X_scaled)
        accuracy = accuracy_score(y, y_pred)
        w = model.coef_[0].astype(np.float32)
        b = model.intercept_.astype(np.float32)
        weights = np.concatenate([w, b])

    return {
        "client_id": client_id,
        "weights": weights,
        "n_samples": n_samples,
        "is_malicious": malicious,
    }


# ─────────────────────────────────────────────────────────────────────────────
# Weight submission
# ─────────────────────────────────────────────────────────────────────────────

async def submit_weights(client_id: str, weights: List[float], n_samples: int) -> Dict:
    if client_id not in clients:
        return {"error": "Unknown client"}

    entry = {
        "client_id": client_id,
        "weights": np.array(weights, dtype=np.float32),
        "n_samples": n_samples,
        "submitted_at": datetime.utcnow().isoformat(),
    }
    pending_weights.append(entry)
    clients[client_id]["status"] = "submitted"
    clients[client_id]["rounds_participated"] += 1

    await broadcast("weight_submitted", {"client_id": client_id, "n_samples": n_samples})

    if len(pending_weights) >= MIN_CLIENTS_FOR_ROUND:
        await _run_aggregation_round()

    return {"status": "accepted", "pending": len(pending_weights)}


# ─────────────────────────────────────────────────────────────────────────────
# Aggregation round
# ─────────────────────────────────────────────────────────────────────────────

async def _run_aggregation_round():
    global global_model_weights, global_model_version
    global pending_weights

    batch = pending_weights.copy()
    pending_weights.clear()

    weights_list = [e["weights"] for e in batch]
    sample_counts = [e["n_samples"] for e in batch]
    client_ids = [e["client_id"] for e in batch]

    # Pad/truncate weights to uniform length
    max_len = max(len(w) for w in weights_list)
    padded = [np.pad(w, (0, max_len - len(w))) for w in weights_list]

    # Anomaly detection
    clean_idx, anom_idx, method = detect_anomalies(padded)

    # Mark clients
    for i in anom_idx:
        cid = client_ids[i]
        if cid in clients:
            clients[cid]["is_malicious"] = True
            clients[cid]["status"] = "rejected"

        event = {
            "id": str(uuid.uuid4())[:8],
            "ts": datetime.utcnow().isoformat(),
            "client_id": cid,
            "method": method,
            "severity": "HIGH",
            "message": f"Malicious update rejected from client {cid}",
        }
        security_events.append(event)
        await broadcast("security_alert", event)
        logger.warning(f"[SECURITY] Anomalous client rejected: {cid}")

    # Aggregate clean weights
    clean_weights = [padded[i] for i in clean_idx]
    clean_counts = [sample_counts[i] for i in clean_idx]

    if not clean_weights:
        logger.error("All submitted weights were anomalous — round skipped.")
        return

    aggregated, agg_method = aggregate(clean_weights, clean_counts)
    global_model_weights = aggregated
    global_model_version += 1

    # Simulated accuracy (improves over rounds with noise)
    base_acc = min(0.62 + global_model_version * 0.018 + np.random.uniform(-0.02, 0.02), 0.97)

    round_stat = {
        "round": global_model_version,
        "ts": datetime.utcnow().isoformat(),
        "total_clients": len(batch),
        "clean_clients": len(clean_idx),
        "rejected_clients": len(anom_idx),
        "agg_method": agg_method,
        "anomaly_method": method,
        "accuracy": round(base_acc, 4),
        "loss": round(max(0.05, 1 - base_acc + np.random.uniform(-0.02, 0.02)), 4),
    }
    round_history.append(round_stat)

    # Persist model
    _save_model(aggregated, global_model_version)

    # Reset clean clients
    for i in clean_idx:
        cid = client_ids[i]
        if cid in clients:
            clients[cid]["status"] = "idle"
            clients[cid]["contributions"] += 1

    await broadcast("round_complete", round_stat)
    logger.info(f"[FL] Round {global_model_version} complete — acc={base_acc:.4f}, clean={len(clean_idx)}, rejected={len(anom_idx)}")


# ─────────────────────────────────────────────────────────────────────────────
# Model persistence
# ─────────────────────────────────────────────────────────────────────────────

def _save_model(weights: np.ndarray, version: int):
    path = STORAGE_DIR / f"model_v{version}.pkl"
    with open(path, "wb") as f:
        pickle.dump({"weights": weights, "version": version, "ts": datetime.utcnow().isoformat()}, f)
    logger.info(f"[MODEL] Saved model_v{version}.pkl")


def load_latest_model() -> Optional[Dict]:
    pkls = sorted(STORAGE_DIR.glob("model_v*.pkl"))
    if not pkls:
        return None
    with open(pkls[-1], "rb") as f:
        return pickle.load(f)


def get_global_model_info() -> Dict:
    return {
        "version": global_model_version,
        "weights_available": global_model_weights is not None,
        "weights_shape": list(global_model_weights.shape) if global_model_weights is not None else [],
        "rounds_completed": len(round_history),
    }


# ─────────────────────────────────────────────────────────────────────────────
# Auto-simulation
# ─────────────────────────────────────────────────────────────────────────────

async def auto_simulate_round(inject_malicious: bool = False):
    """Auto-register clients, train locally, submit weights — one complete round."""
    regions = ["Mumbai", "Delhi", "Bangalore", "Chennai", "Hyderabad"]
    n_clients = np.random.randint(3, 7)

    sim_clients = []
    for i in range(n_clients):
        is_mal = inject_malicious and (i == n_clients - 1)
        name = f"Edge-Node-{np.random.randint(100,999)}"
        region = np.random.choice(regions)

        cid = register_client(name, region)["id"]
        clients[cid]["is_malicious"] = is_mal

        # Simulate telemetry
        telem = _simulate_telemetry(cid, malicious=is_mal)
        telemetry_state[cid] = telem

        result = _local_train(cid, malicious=is_mal)
        sim_clients.append(result)

        await broadcast("client_training", {
            "client_id": cid,
            "name": name,
            "region": region,
            "is_malicious": is_mal,
            "telemetry": telem,
        })
        await asyncio.sleep(0.1)

    # Submit weights
    for res in sim_clients:
        w_list = res["weights"].tolist()
        await submit_weights(res["client_id"], w_list, res["n_samples"])
        await asyncio.sleep(0.05)

    return {"simulated_clients": n_clients}
