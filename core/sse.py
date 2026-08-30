"""
core/sse.py — Server-Sent Events manager singleton
====================================================
Import `sse_manager` from here to push real-time events
to all connected dashboard clients.

Usage (from any module):
    from core.sse import sse_manager
    await sse_manager.broadcast("new_incident", {"id": ..., "severity": ..., "title": ...})
"""

from __future__ import annotations

import asyncio
import json
import logging
from asyncio import Queue
from datetime import datetime, timezone
from typing import AsyncGenerator

logger = logging.getLogger(__name__)


class SSEManager:
    """
    Manages a list of active SSE client queues.
    When broadcast() is called the event is pushed
    to every connected client's queue.
    """

    def __init__(self) -> None:
        self._clients: list[Queue] = []

    def add_client(self) -> Queue:
        q: Queue = asyncio.Queue(maxsize=100)
        self._clients.append(q)
        logger.debug("SSE client added (total: %d)", len(self._clients))
        return q

    def remove_client(self, q: Queue) -> None:
        if q in self._clients:
            self._clients.remove(q)
        logger.debug("SSE client removed (total: %d)", len(self._clients))

    async def broadcast(self, event_type: str, data: dict) -> None:
        """Push an event to all connected clients."""
        payload = {
            "type": event_type,
            "data": data,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        dead: list[Queue] = []
        for q in list(self._clients):
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                dead.append(q)
        for q in dead:
            self.remove_client(q)
        if self._clients:
            logger.debug("SSE broadcast '%s' → %d client(s)", event_type, len(self._clients))

    @property
    def client_count(self) -> int:
        return len(self._clients)


async def event_generator(q: Queue) -> AsyncGenerator[str, None]:
    """
    Yields SSE-formatted strings from the client queue.
    Sends a comment ping every 15 s to keep the connection alive.
    """
    while True:
        try:
            payload = await asyncio.wait_for(q.get(), timeout=15.0)
            data = json.dumps(payload)
            yield f"data: {data}\n\n"
        except asyncio.TimeoutError:
            yield ": ping\n\n"
        except (asyncio.CancelledError, GeneratorExit):
            break
        except Exception as exc:
            logger.debug("event_generator error: %s", exc)
            break


# Module-level singleton — import this, do not instantiate a new one
sse_manager = SSEManager()