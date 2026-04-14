"""
FL 5G Security Anomaly Detection — FastAPI entry point.
"""
import asyncio
import logging
import sys
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from api.routes import router
from api.websocket import ws_router, broadcast
from services import federated as fl

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("main")

# ── Wire broadcast into FL engine ─────────────────────────────────────────────
fl.set_broadcast(broadcast)


# ── Background simulation task ────────────────────────────────────────────────
_sim_task: asyncio.Task = None

async def _simulation_loop():
    """Run automated FL rounds every 12 seconds."""
    await asyncio.sleep(3)          # warm-up delay
    round_num = 0
    while True:
        try:
            inject_mal = (round_num % 4 == 3)   # inject malicious every 4th round
            await fl.auto_simulate_round(inject_malicious=inject_mal)
            round_num += 1
        except Exception as e:
            logger.error(f"Simulation loop error: {e}")
        await asyncio.sleep(12)


# ── Lifespan ──────────────────────────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    global _sim_task
    logger.info("[STARTUP] FL 5G System starting up...")

    # Try loading any existing model
    existing = fl.load_latest_model()
    if existing:
        fl.global_model_weights = existing["weights"]
        fl.global_model_version = existing["version"]
        logger.info(f"Loaded existing model v{existing['version']}")

    # Start background simulation
    _sim_task = asyncio.create_task(_simulation_loop())
    logger.info("[STARTUP] Auto-simulation loop started (12s interval)")

    yield

    # Shutdown
    if _sim_task:
        _sim_task.cancel()
        try:
            await _sim_task
        except asyncio.CancelledError:
            pass
    logger.info("[SHUTDOWN] FL 5G System stopped.")


# ── FastAPI app ───────────────────────────────────────────────────────────────
app = FastAPI(
    title="FL 5G Security Anomaly Detection",
    description="Privacy-preserving federated learning for 5G network security",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS — allow all origins for local dev
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount routers
app.include_router(router)
app.include_router(ws_router)


# ── Global exception handler ──────────────────────────────────────────────────
@app.exception_handler(Exception)
async def global_exception_handler(request, exc):
    logger.error(f"Unhandled exception: {exc}", exc_info=True)
    return JSONResponse(status_code=500, content={"detail": str(exc)})


# ── Dev runner ────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=False,
        log_level="info",
    )
