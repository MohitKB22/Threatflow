"""Thread-safe fan-out of live updates to Server-Sent-Events subscribers."""

from __future__ import annotations

import asyncio
import json
import threading
from typing import Any, Optional, Set


class EventBus:
    """Worker threads call publish(); each SSE client drains its own asyncio.Queue."""

    QUEUE_SIZE = 500

    def __init__(self) -> None:
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._subscribers: Set[asyncio.Queue] = set()
        self._lock = threading.Lock()

    def bind(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=self.QUEUE_SIZE)
        with self._lock:
            self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        with self._lock:
            self._subscribers.discard(q)

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)

    def publish(self, event: str, data: Any) -> None:
        if self._loop is None or not self._subscribers:
            return
        message = f"event: {event}\ndata: {json.dumps(data, default=str, separators=(',', ':'))}\n\n"
        try:
            self._loop.call_soon_threadsafe(self._fanout, message)
        except RuntimeError:          # loop closed during shutdown
            pass

    def _fanout(self, message: str) -> None:
        with self._lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait(message)
            except asyncio.QueueFull:   # slow client: drop rather than block the producer
                pass
