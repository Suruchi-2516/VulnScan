"""Token-bucket rate limiter.

Picture a bucket that holds up to `capacity` tokens and refills at `refill_per_s`.
Every request takes one token; an empty bucket means "slow down". This allows short
bursts but caps the sustained rate. One bucket per key (user id, IP address, ...).

Limitation: buckets live in this process's memory. Running several web processes means
each has its own buckets (the DB-backed limits in the store still apply across all).
"""
import threading
import time


class TokenBucketLimiter:
    def __init__(self, capacity, refill_per_s, clock=time.monotonic, max_keys=20000):
        self.capacity, self.refill, self.clock, self.max_keys = float(capacity), float(refill_per_s), clock, max_keys
        self._buckets = {}  # key -> (tokens, last_seen)
        self._lock = threading.Lock()

    def take(self, key):
        """Return (allowed, retry_after_seconds)."""
        now = self.clock()
        with self._lock:
            tokens, last = self._buckets.get(key, (self.capacity, now))
            tokens = min(self.capacity, tokens + (now - last) * self.refill)
            if tokens >= 1:
                self._buckets[key] = (tokens - 1, now)
                allowed, retry = True, 0.0
            else:
                self._buckets[key] = (tokens, now)
                allowed, retry = False, (1 - tokens) / self.refill
            if len(self._buckets) > self.max_keys:  # bound memory: forget buckets that are full again
                full_after = self.capacity / self.refill
                self._buckets = {k: v for k, v in self._buckets.items() if now - v[1] < full_after}
        return allowed, retry
