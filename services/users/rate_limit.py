"""Bounded, process-local fixed-window limiter for expensive login attempts."""

from math import ceil
from threading import Lock
from time import monotonic

from werkzeug.exceptions import TooManyRequests


class LoginRateLimiter:
    def __init__(self, limit, window, *, max_clients=4096, clock=monotonic):
        if limit < 1 or window < 1 or max_clients < 1:
            raise ValueError("Login rate limit settings must be positive")
        self.limit = limit
        self.window = window
        self.max_clients = max_clients
        self.clock = clock
        self.lock = Lock()
        self.counts = {}
        self.deadline = 0

    def check(self, client_address):
        with self.lock:
            now = self.clock()
            if now >= self.deadline:
                self.counts.clear()
                self.deadline = now + self.window
            # Excess clients share one bucket so memory cannot grow without bound.
            bucket = client_address
            if bucket not in self.counts and len(self.counts) >= self.max_clients:
                bucket = None
            count = self.counts.get(bucket, 0)
            if count >= self.limit:
                raise TooManyRequests("Too many login attempts", retry_after=ceil(self.deadline - now))
            self.counts[bucket] = count + 1
