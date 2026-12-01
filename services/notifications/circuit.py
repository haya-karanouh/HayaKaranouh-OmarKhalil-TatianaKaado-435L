"""Thread-safe circuit breaker for the Users recipient lookup."""

from math import ceil
from threading import Lock
from time import monotonic

from werkzeug.exceptions import ServiceUnavailable


class RecipientCircuit:
    def __init__(self, threshold, cooldown, logger, *, clock=monotonic):
        if threshold < 1 or cooldown <= 0:
            raise ValueError("Circuit threshold and cooldown must be positive")
        self.threshold = threshold
        self.cooldown = cooldown
        self.logger = logger
        self.clock = clock
        self.lock = Lock()
        self.failures = 0
        self.open_until = None
        self.probe_running = False
        self.generation = 0

    def call(self, operation):
        with self.lock:
            generation = self.generation
            if self.open_until is not None:
                wait = self.open_until - self.clock()
                if wait > 0 or self.probe_running:
                    raise ServiceUnavailable(
                        "Users service temporarily unavailable. Try again later",
                        retry_after=max(1, ceil(wait)),
                    )
                self.probe_running = True
                self.logger.info("Recipient circuit half-open: trying one Users request")

        try:
            result = operation()
        except ServiceUnavailable:
            self._finish(generation, failed=True)
            raise
        except Exception:
            # Unexpected errors retain HTTP 500 and release an in-flight recovery slot.
            self._finish(generation, failed=True)
            raise
        self._finish(generation, failed=False)
        return result

    def _finish(self, generation, *, failed):
        with self.lock:
            if generation != self.generation:
                return
            if failed:
                self.failures += 1
                if self.probe_running or self.failures >= self.threshold:
                    self.open_until = self.clock() + self.cooldown
                    self.probe_running = False
                    self.generation += 1
                    self.logger.warning("Recipient circuit open: pausing Users requests")
                return
            if self.probe_running:
                self.logger.info("Recipient circuit closed: Users service recovered")
                self.generation += 1
            self.failures = 0
            self.open_until = None
            self.probe_running = False
