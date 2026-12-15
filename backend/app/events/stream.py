from __future__ import annotations

import asyncio
from collections import defaultdict
import threading
from typing import Any
import uuid

from fastapi import WebSocket


class EventStreamBroadcaster:
    """Tenant-scoped WebSocket connection manager for real-time security event updates."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._connections: dict[str, list[tuple[WebSocket, asyncio.AbstractEventLoop]]] = defaultdict(list)

    async def connect(self, organization_id: uuid.UUID, websocket: WebSocket) -> None:
        await websocket.accept()
        loop = asyncio.get_running_loop()
        with self._lock:
            self._connections[str(organization_id)].append((websocket, loop))

    def disconnect(self, organization_id: uuid.UUID, websocket: WebSocket) -> None:
        key = str(organization_id)
        with self._lock:
            entries = self._connections.get(key)
            if not entries:
                return
            self._connections[key] = [(ws, lp) for ws, lp in entries if ws is not websocket]
            if not self._connections[key]:
                self._connections.pop(key, None)

    def broadcast_sync(self, organization_id: uuid.UUID, payload: dict[str, Any]) -> None:
        """Schedule a JSON payload broadcast to all active WebSocket clients for a tenant."""
        key = str(organization_id)
        with self._lock:
            targets = list(self._connections.get(key, []))
        for ws, loop in targets:
            try:
                if not loop.is_closed():
                    loop.call_soon_threadsafe(asyncio.create_task, self._safe_send(ws, organization_id, payload))
            except RuntimeError:
                self.disconnect(organization_id, ws)

    async def _safe_send(self, websocket: WebSocket, organization_id: uuid.UUID, payload: dict[str, Any]) -> None:
        try:
            await websocket.send_json(payload)
        except Exception:
            self.disconnect(organization_id, websocket)


event_broadcaster = EventStreamBroadcaster()
