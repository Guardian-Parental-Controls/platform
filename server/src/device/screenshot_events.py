"""
In-process SSE hub for per-device screenshot history updates.

Assumes a single Gunicorn worker (current Docker default). If workers are scaled
beyond 1, use Redis/pub-sub or similar for cross-worker broadcast.
"""

import logging
import queue
import threading
from datetime import datetime, timezone

_LOGGER = logging.getLogger(__name__)

_SUBSCRIBER_QUEUE_SIZE = 100


class ScreenshotEventsHub:
    """Thread-safe per-device pub/sub hub for screenshot history events."""

    def __init__(self):
        self._lock = threading.Lock()
        self._subscribers: dict[str, set[queue.Queue]] = {}

    def subscribe(self, system_id: str) -> queue.Queue:
        subscriber_queue: queue.Queue = queue.Queue(maxsize=_SUBSCRIBER_QUEUE_SIZE)
        with self._lock:
            self._subscribers.setdefault(system_id, set()).add(subscriber_queue)
        return subscriber_queue

    def unsubscribe(self, system_id: str, subscriber_queue: queue.Queue) -> None:
        with self._lock:
            subscribers = self._subscribers.get(system_id)
            if not subscribers:
                return
            subscribers.discard(subscriber_queue)
            if not subscribers:
                self._subscribers.pop(system_id, None)

    def subscriber_count(self, system_id: str) -> int:
        with self._lock:
            return len(self._subscribers.get(system_id, ()))

    def publish(self, system_id: str, payload: dict) -> None:
        with self._lock:
            subscribers = list(self._subscribers.get(system_id, ()))
        for subscriber_queue in subscribers:
            try:
                subscriber_queue.put_nowait(payload)
            except queue.Full:
                try:
                    subscriber_queue.get_nowait()
                except queue.Empty:
                    pass
                try:
                    subscriber_queue.put_nowait(payload)
                except queue.Full:
                    _LOGGER.warning(
                        'Screenshot SSE subscriber queue full for %s; dropping update',
                        system_id,
                    )


screenshot_events_hub = ScreenshotEventsHub()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def notify_screenshot_stored(system_id: str, screenshot: dict) -> None:
    screenshot_events_hub.publish(
        system_id,
        {
            'type': 'screenshot',
            'reason': 'stored',
            'ts': _now_iso(),
            'screenshot': screenshot,
        },
    )


def notify_screenshots_reset(system_id: str, reason: str = 'cleared') -> None:
    screenshot_events_hub.publish(
        system_id,
        {
            'type': 'reset',
            'reason': reason,
            'ts': _now_iso(),
        },
    )
