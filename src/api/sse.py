"""
SSE broadcast manager for the FastAPI dashboard.

Each connected client gets its own asyncio.Queue. The workflow
status_callback posts to broadcast_status() which fans out to all queues.
Because the workflow runs in a thread (LangGraph is synchronous), we post
into the event loop from a thread using asyncio.run_coroutine_threadsafe.
"""

import asyncio
import json
from datetime import datetime, timezone


class SSEManager:
    def __init__(self):
        self._clients: list[asyncio.Queue] = []
        self._loop: asyncio.AbstractEventLoop | None = None
        # Current shared state (latest broadcast)
        self.current_state: dict = {
            "stage": "idle",
            "message": "Ready",
            "run_id": None,
            "error": None,
            "result": None,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def set_loop(self, loop: asyncio.AbstractEventLoop):
        """Capture the running event loop so threads can schedule coroutines."""
        self._loop = loop

    def add_client(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=200)
        self._clients.append(q)
        return q

    def remove_client(self, q: asyncio.Queue):
        try:
            self._clients.remove(q)
        except ValueError:
            pass

    async def _fan_out(self, payload: str):
        """Push payload to every connected client queue (async)."""
        dead = []
        for q in list(self._clients):
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                dead.append(q)
        for q in dead:
            self.remove_client(q)

    def broadcast(self, status: dict):
        """Thread-safe broadcast — can be called from any thread."""
        self.current_state.update(status)
        payload = json.dumps(status)
        if self._loop and self._loop.is_running():
            asyncio.run_coroutine_threadsafe(self._fan_out(payload), self._loop)

    async def event_generator(self, q: asyncio.Queue):
        """Async generator for a single SSE client connection."""
        # Send current state immediately on connect
        yield f"data: {json.dumps(self.current_state)}\n\n"
        try:
            while True:
                try:
                    # Wait up to 25 s, then send a heartbeat comment
                    data = await asyncio.wait_for(q.get(), timeout=25)
                    yield f"data: {data}\n\n"
                except asyncio.TimeoutError:
                    yield ": heartbeat\n\n"
        except asyncio.CancelledError:
            pass


# Module-level singleton used by routes.py
sse_manager = SSEManager()
