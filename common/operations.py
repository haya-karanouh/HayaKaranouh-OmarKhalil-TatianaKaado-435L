"""Readiness checks and bounded, process-local request throttling."""
from collections import OrderedDict
from threading import Lock
from time import monotonic
import math
import os

import requests
from flask import jsonify, request
from sqlalchemy import text

from common.config import SERVICE_URLS
from common.db import db

DEPENDENCIES = {
    "users": (), "assets": ("users",), "incidents": ("users", "assets"),
    "threats": ("users",), "logs": (), "reports": ("users", "assets", "incidents", "threats", "vulnerabilities", "logs"),
    "vulnerabilities": ("assets", "users"), "notifications": ("users",), "playbooks": ("users",),
}


class RateLimiter:
    """Fixed windows keyed by socket peer; forwarded headers are deliberately ignored."""
    def __init__(self, limit, window, capacity=10000, clock=monotonic):
        if limit < 1 or window <= 0 or capacity < 1:
            raise ValueError("Rate limit, window and capacity must be positive")
        self.limit, self.window, self.capacity, self.clock = limit, window, capacity, clock
        self.buckets = OrderedDict()
        self.lock = Lock()

    def allow(self, key):
        now = self.clock()
        with self.lock:
            # Only expire old entries; never evict an active quota to admit a new peer.
            while self.buckets and next(iter(self.buckets.values()))[0] <= now:
                self.buckets.popitem(last=False)
            if key not in self.buckets:
                if len(self.buckets) >= self.capacity:
                    return False, max(1, math.ceil(next(iter(self.buckets.values()))[0] - now))
                self.buckets[key] = [now + self.window, 0]
            bucket = self.buckets[key]
            if bucket[1] >= self.limit:
                return False, max(1, math.ceil(bucket[0] - now))
            bucket[1] += 1
            return True, 0


def install_operations(app, service):
    limit = int(os.getenv(f"{service.upper()}_RATE_LIMIT", os.getenv("RATE_LIMIT", "120")))
    window = float(os.getenv("RATE_WINDOW_SECONDS", "60"))
    limiter = RateLimiter(limit, window)
    app.extensions["rate_limiter"] = limiter

    @app.before_request
    def throttle():
        if request.path in ("/health", "/ready"):
            return None
        allowed, retry = limiter.allow(request.remote_addr or "unknown")
        if not allowed:
            response = jsonify(status="error", message="Request rate limit exceeded")
            response.status_code = 429
            response.headers["Retry-After"] = str(retry)
            return response

    if any(rule.rule == "/ready" for rule in app.url_map.iter_rules()):
        return

    @app.get("/ready")
    def ready():
        checks = {}
        try:
            table = service if service in ("threats", "vulnerabilities") else "users"
            db.session.execute(text(f"SELECT id FROM {table} LIMIT 1"))
            checks["database"] = True
        except Exception:
            db.session.rollback()
            checks["database"] = False
        for dependency in DEPENDENCIES[service]:
            try:
                response = requests.get(f"{SERVICE_URLS[dependency]}/health", timeout=(0.5, 0.5))
                body = response.json()
                checks[dependency] = response.status_code == 200 and body.get("status") == "success"
            except (requests.RequestException, ValueError, TypeError, AttributeError):
                checks[dependency] = False
        healthy = all(checks.values())
        return jsonify(status="success" if healthy else "error", message="Ready" if healthy else "Required dependency unavailable",
                       data={"service": service, "ready": healthy, "checks": checks}), 200 if healthy else 503
