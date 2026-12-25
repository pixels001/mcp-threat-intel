import time
from collections import deque


class RateLimiter:
    """Sliding window: at most `limit` calls per `window` seconds."""

    def __init__(self, limit: int, window: float):
        self.limit, self.window = limit, window
        self.calls = deque()

    def try_acquire(self) -> float:
        """0.0 if the call may proceed now, otherwise seconds to wait."""
        now = time.monotonic()
        while self.calls and now - self.calls[0] >= self.window:
            self.calls.popleft()
        if len(self.calls) < self.limit:
            self.calls.append(now)
            return 0.0
        return self.window - (now - self.calls[0])
