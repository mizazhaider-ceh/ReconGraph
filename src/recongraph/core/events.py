"""Event Engine — real-time graph updates for agents and the dashboard.

In-process pub/sub, thread-safe across the worker-thread writers (SDK) and the
asyncio WebSocket readers (API). Keeps a short per-project history ring so a client
that just connected can backfill, and so polling clients still work.

For multi-process deployments, swap this bus for a Redis/NATS-backed one behind the
same publish()/subscribe() surface — nothing else changes.
"""
from __future__ import annotations

import asyncio
import threading
from collections import deque
from datetime import datetime, timezone
from typing import Any


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class EventBus:
    def __init__(self, history: int = 250):
        self._subs: dict[str, set[tuple[asyncio.AbstractEventLoop, asyncio.Queue]]] = {}
        self._hist: dict[str, deque] = {}
        self._history = history
        self._lock = threading.Lock()
        self._seq = 0

    def publish(self, project: str, event: dict[str, Any]) -> None:
        with self._lock:
            self._seq += 1
            evt = {"seq": self._seq, "ts": _now(), "project": project, **event}
            self._hist.setdefault(project, deque(maxlen=self._history)).append(evt)
            subs = list(self._subs.get(project, ()))
        for loop, q in subs:
            try:
                loop.call_soon_threadsafe(q.put_nowait, evt)
            except Exception:
                pass  # a dead loop/full queue must never break a graph write

    def subscribe(self, project: str) -> tuple[asyncio.Queue, tuple]:
        loop = asyncio.get_running_loop()
        q: asyncio.Queue = asyncio.Queue(maxsize=1000)
        handle = (loop, q)
        with self._lock:
            self._subs.setdefault(project, set()).add(handle)
        return q, handle

    def unsubscribe(self, project: str, handle: tuple) -> None:
        with self._lock:
            self._subs.get(project, set()).discard(handle)

    def history(self, project: str, limit: int = 50) -> list[dict]:
        with self._lock:
            return list(self._hist.get(project, ()))[-limit:]

    def subscriber_count(self, project: str) -> int:
        with self._lock:
            return len(self._subs.get(project, ()))


# module-level singleton
bus = EventBus()
