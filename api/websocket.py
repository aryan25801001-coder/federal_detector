"""WebSocket manager — broadcasts to all connected clients."""
import asyncio
import logging
from typing import Set

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

logger = logging.getLogger("api.websocket")
ws_router = APIRouter()

# Active WebSocket connections
_connections: Set[WebSocket] = set()


async def broadcast(message: str):
    """Send a message to every connected WebSocket client."""
    dead: Set[WebSocket] = set()
    for ws in _connections.copy():
        try:
            await ws.send_text(message)
        except Exception:
            dead.add(ws)
    _connections.difference_update(dead)


@ws_router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    _connections.add(websocket)
    client = websocket.client
    logger.info(f"WS connected: {client}")

    try:
        # Send welcome message
        import json
        from datetime import datetime
        await websocket.send_text(json.dumps({
            "type": "connected",
            "data": {"message": "FL 5G WebSocket stream active"},
            "ts": datetime.utcnow().isoformat(),
        }))

        # Keep alive — ping/pong loop
        while True:
            try:
                msg = await asyncio.wait_for(websocket.receive_text(), timeout=30.0)
                if msg == "ping":
                    await websocket.send_text(json.dumps({"type": "pong"}))
            except asyncio.TimeoutError:
                # Send heartbeat
                await websocket.send_text(json.dumps({"type": "heartbeat", "ts": datetime.utcnow().isoformat()}))
    except WebSocketDisconnect:
        logger.info(f"WS disconnected: {client}")
    except Exception as e:
        logger.warning(f"WS error: {e}")
    finally:
        _connections.discard(websocket)
        logger.info(f"WS cleanup: {client}")
