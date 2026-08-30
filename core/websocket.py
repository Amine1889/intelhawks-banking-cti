"""
core/websocket.py — WebSocket connection manager singleton
==========================================================
Import `manager` from here to broadcast real-time events
to all connected dashboard clients.

Usage (from any module):
    from core.websocket import manager
    await manager.broadcast({"type": "new_incident", "incident": {...}})
"""

from __future__ import annotations

import logging
from typing import List

from fastapi import WebSocket

logger = logging.getLogger(__name__)


class ConnectionManager:
    def __init__(self) -> None:
        self.active: List[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active.append(websocket)
        logger.info("WebSocket client connected (total: %d)", len(self.active))

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self.active:
            self.active.remove(websocket)
        logger.info("WebSocket client disconnected (total: %d)", len(self.active))

    async def broadcast(self, message: dict) -> None:
        dead: List[WebSocket] = []
        for ws in list(self.active):
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(ws)

    @property
    def connection_count(self) -> int:
        return len(self.active)


# Module-level singleton — import this, do not instantiate a new one
manager = ConnectionManager()
