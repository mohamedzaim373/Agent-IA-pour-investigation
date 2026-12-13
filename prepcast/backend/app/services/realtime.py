"""In-process WebSocket hub: one channel per service day. Single uvicorn process only; a
multi-process deployment would put a broker (e.g. PostgreSQL LISTEN/NOTIFY) behind it."""

import asyncio
import json
import logging
from collections import defaultdict
from typing import Any

from fastapi import WebSocket

logger = logging.getLogger(__name__)


class Hub:
    def __init__(self) -> None:
        self._channels: dict[int, set[WebSocket]] = defaultdict(set)

    async def join(self, service_day_id: int, socket: WebSocket) -> None:
        self._channels[service_day_id].add(socket)

    def leave(self, service_day_id: int, socket: WebSocket) -> None:
        self._channels[service_day_id].discard(socket)

    def listeners(self, service_day_id: int) -> int:
        return len(self._channels[service_day_id])

    async def broadcast(self, service_day_id: int, message: dict[str, Any]) -> None:
        payload = json.dumps(message, ensure_ascii=False)
        sockets = list(self._channels[service_day_id])
        results = await asyncio.gather(
            *(s.send_text(payload) for s in sockets), return_exceptions=True
        )
        for socket, result in zip(sockets, results, strict=True):
            if isinstance(result, Exception):
                self.leave(service_day_id, socket)


hub = Hub()


async def notify(service_day_id: int, reason: str, toast: str | None = None) -> None:
    """Tell every screen of this service day to refresh (and optionally show a toast)."""
    await hub.broadcast(service_day_id, {"type": "refresh", "reason": reason, "toast": toast})
