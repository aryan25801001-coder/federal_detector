"""
Core configuration for FL 5G Security System.
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent
STORAGE_DIR = BASE_DIR / "storage" / "models"
STORAGE_DIR.mkdir(parents=True, exist_ok=True)

# JWT
SECRET_KEY = os.getenv("SECRET_KEY", "fl5g-super-secret-key-2025-production")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

# Federated Learning
MIN_CLIENTS_FOR_ROUND = 2
MAX_ROUNDS = 100
ANOMALY_THRESHOLD = 3.0      # Z-score threshold
ISOLATION_CONTAMINATION = 0.2

# Simulation
FEATURES = ["latency", "jitter", "packet_loss", "rsrp", "ue_load"]
NUM_CLASSES = 2              # normal / anomaly
