"""REST API routes."""
import logging
from typing import List, Optional

from fastapi import APIRouter, HTTPException, Depends, Header
from pydantic import BaseModel

from core.security import generate_client_token, verify_token
from services import federated as fl

logger = logging.getLogger("api.routes")
router = APIRouter()


# ── Pydantic schemas ──────────────────────────────────────────────────────────

class RegisterClientRequest(BaseModel):
    name: str
    region: str = "unknown"

class SubmitWeightsRequest(BaseModel):
    client_id: str
    weights: List[float]
    n_samples: int = 100
    token: Optional[str] = None

class SimulateRequest(BaseModel):
    inject_malicious: bool = False


# ── Auth helper ───────────────────────────────────────────────────────────────

def _optional_auth(authorization: Optional[str] = Header(None)) -> Optional[dict]:
    """Soft auth — log if missing but don't hard-block for demo."""
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ", 1)[1]
        return verify_token(token)
    return None


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.get("/")
async def root():
    return {
        "service": "FL 5G Security Anomaly Detection",
        "version": "1.0.0",
        "status": "operational",
    }


@router.get("/status")
async def system_status():
    return {
        "status": "operational",
        "total_clients": len(fl.clients),
        "active_clients": len(fl.get_active_clients()),
        "malicious_clients": len(fl.get_malicious_clients()),
        "global_model": fl.get_global_model_info(),
        "rounds_completed": len(fl.round_history),
        "security_events": len(fl.security_events),
        "pending_weights": len(fl.pending_weights),
        "last_round": fl.round_history[-1] if fl.round_history else None,
    }


@router.post("/register_client")
async def register_client(req: RegisterClientRequest):
    client = fl.register_client(req.name, req.region)
    token = generate_client_token(client["id"])
    return {
        "client_id": client["id"],
        "name": client["name"],
        "region": client["region"],
        "token": token,
        "registered_at": client["registered_at"],
    }


@router.post("/submit_weights")
async def submit_weights(req: SubmitWeightsRequest):
    if req.client_id not in fl.clients:
        raise HTTPException(status_code=404, detail="Client not found. Register first.")
    if not req.weights:
        raise HTTPException(status_code=400, detail="Weights list is empty.")

    result = await fl.submit_weights(req.client_id, req.weights, req.n_samples)
    if "error" in result:
        raise HTTPException(status_code=400, detail=result["error"])
    return result


@router.get("/get_global_model")
async def get_global_model():
    info = fl.get_global_model_info()
    if not info["weights_available"]:
        raise HTTPException(status_code=404, detail="No global model available yet.")
    return {
        **info,
        "weights": fl.global_model_weights.tolist() if fl.global_model_weights is not None else [],
    }


@router.get("/clients")
async def list_clients():
    return {"clients": fl.get_all_clients(), "total": len(fl.clients)}


@router.get("/rounds")
async def list_rounds():
    return {
        "rounds": fl.round_history,
        "total": len(fl.round_history),
    }


@router.get("/security_events")
async def list_security_events():
    return {
        "events": list(reversed(fl.security_events))[:50],
        "total": len(fl.security_events),
    }


@router.get("/telemetry")
async def get_telemetry():
    return {
        "telemetry": fl.telemetry_state,
        "client_count": len(fl.telemetry_state),
    }


@router.post("/simulate")
async def simulate_round(req: SimulateRequest):
    """Trigger one full federated round with optional malicious injection."""
    result = await fl.auto_simulate_round(inject_malicious=req.inject_malicious)
    return {"status": "round_triggered", **result}


@router.post("/simulate_attack")
async def simulate_attack():
    """Inject a malicious client into the next round."""
    result = await fl.auto_simulate_round(inject_malicious=True)
    return {"status": "attack_injected", **result}


@router.delete("/reset")
async def reset_system():
    """Reset all in-memory state (dev/demo use)."""
    fl.clients.clear()
    fl.pending_weights.clear()
    fl.round_history.clear()
    fl.security_events.clear()
    fl.telemetry_state.clear()
    fl.global_model_weights = None
    fl.global_model_version = 0
    return {"status": "reset_complete"}
