"""Small in-memory token buckets used for network rate limits.

Rate counters are intentionally in-memory and reset when the gateway process
restarts, as documented in the README.
"""

from __future__ import annotations


class TokenBucket:
    """A token bucket with capacity ``rpm`` and refill rate ``rpm / 60``/sec."""

    def __init__(self, capacity: float, refill_per_second: float, now: float) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        if refill_per_second <= 0:
            raise ValueError("refill_per_second must be positive")
        self.capacity = float(capacity)
        self.refill_per_second = float(refill_per_second)
        self.tokens = float(capacity)
        self.updated_at = float(now)

    @classmethod
    def from_rpm(cls, rpm: int, now: float) -> "TokenBucket":
        return cls(capacity=float(rpm), refill_per_second=float(rpm) / 60.0, now=now)

    def _refill(self, now: float) -> None:
        if now > self.updated_at:
            elapsed = now - self.updated_at
            self.tokens = min(
                self.capacity,
                self.tokens + elapsed * self.refill_per_second,
            )
        self.updated_at = max(self.updated_at, now)

    def try_acquire(self, now: float, amount: float = 1.0) -> tuple[bool, float]:
        """Try to consume ``amount`` tokens.

        Returns ``(allowed, retry_after_seconds)``.  On denial no tokens are
        consumed and ``retry_after_seconds`` is the time until enough tokens
        accumulate for this request.
        """

        self._refill(now)
        if self.tokens >= amount:
            self.tokens -= amount
            return True, 0.0
        deficit = amount - self.tokens
        retry_after = deficit / self.refill_per_second if self.refill_per_second > 0 else 0.0
        return False, max(0.0, retry_after)
