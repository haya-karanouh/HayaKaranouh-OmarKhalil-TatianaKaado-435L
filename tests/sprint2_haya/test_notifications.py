from concurrent.futures import ThreadPoolExecutor
from threading import Event
from types import SimpleNamespace

import pytest
import requests
from werkzeug.exceptions import ServiceUnavailable

from common.constants import EMPLOYEE
from common.db import db
from common.models import Notification
from services.notifications.routes import service


@pytest.fixture
def notifications(make_app):
    return make_app("notifications")


@pytest.fixture
def notice():
    return {"user_id": 2, "title": "Test alert", "message": "Review the alert",
            "notification_type": "Security Alert", "severity": "High"}


@pytest.fixture
def peer(monkeypatch):
    from services.notifications import service as module

    def configure(handler):
        monkeypatch.setattr(module, "call_service", handler)

    return configure


def verified(*args, **kwargs):
    return SimpleNamespace(status_code=200, json=lambda: {"status": "success", "data": {"id": 2}})


def test_notify_and_read_is_scoped_and_idempotent(notifications, bearer, notice, peer):
    peer(verified)
    client = notifications.test_client()
    result = client.post("/notifications", json=notice, headers=bearer())
    assert result.status_code == 201
    read_path = f"/notifications/{result.json['data']['id']}/read"
    assert client.put(read_path, headers=bearer(EMPLOYEE, 4, "suspended")).status_code == 403
    owner = bearer(EMPLOYEE, 2, "employee")
    first = client.put(read_path, headers=owner)
    second = client.put(read_path, headers=owner)
    assert first.json["data"]["status"] == "Read"
    assert first.json["data"]["read_at"] == second.json["data"]["read_at"]
    assert "already read" in second.json["message"]


def test_notification_validation_and_permissions(notifications, bearer, notice):
    client = notifications.test_client()
    assert client.get("/notifications/100", headers=bearer()).status_code == 404
    assert client.get("/notifications/100").status_code == 401
    assert client.post("/notifications", json=notice, headers=bearer(EMPLOYEE, 2, "employee")).status_code == 403
    assert client.post("/notifications", json={**notice, "user_id": True}, headers=bearer()).status_code == 400
    assert client.get("/notifications/search?status=unknown", headers=bearer()).status_code == 400


def test_known_missing_recipient_does_not_trip_circuit(make_app, bearer, notice, peer):
    app = make_app("notifications", NOTIFICATIONS_BREAKER_THRESHOLD=1)
    peer(lambda *args, **kw: SimpleNamespace(
        status_code=404, json=lambda: {"status": "error", "message": "User not found"},
    ))
    for _ in range(2):
        assert app.test_client().post("/notifications", json=notice, headers=bearer()).status_code == 404
    assert app.extensions["recipient_circuit"].open_until is None


def test_circuit_opens_rejects_and_recovers(make_app, bearer, notice, peer):
    now, calls = [100.0], []
    app = make_app("notifications", NOTIFICATIONS_BREAKER_THRESHOLD=2, NOTIFICATIONS_BREAKER_COOLDOWN=5)
    breaker = app.extensions["recipient_circuit"]
    breaker.clock = lambda: now[0]

    def failing(method, service_name, path, *, timeout):
        calls.append((method, service_name, path, timeout))
        raise requests.Timeout("private dependency details")

    peer(failing)
    client = app.test_client()
    for _ in range(2):
        result = client.post("/notifications", json=notice, headers=bearer())
        assert result.status_code == 503
        assert "private" not in result.json["message"]
    blocked = client.post("/notifications", json=notice, headers=bearer())
    assert blocked.status_code == 503 and blocked.headers["Retry-After"] == "5"
    assert calls == [("GET", "users", "/internal/users/2", 1.0)] * 2
    with app.app_context():
        assert db.session.query(Notification).count() == 0
    now[0] += 5
    peer(verified)
    assert client.post("/notifications", json=notice, headers=bearer()).status_code == 201
    assert breaker.open_until is None


def test_only_one_half_open_probe_is_allowed(make_app):
    app = make_app("notifications", NOTIFICATIONS_BREAKER_THRESHOLD=1)
    breaker = app.extensions["recipient_circuit"]
    now = [100.0]
    breaker.clock = lambda: now[0]

    def fail():
        raise ServiceUnavailable("Timeout")

    with pytest.raises(ServiceUnavailable):
        breaker.call(fail)
    now[0] = breaker.open_until
    entered, release = Event(), Event()

    def wait_for_release():
        entered.set()
        return release.wait(timeout=3)

    with ThreadPoolExecutor() as pool:
        future = pool.submit(breaker.call, wait_for_release)
        try:
            assert entered.wait(timeout=3)
            with pytest.raises(ServiceUnavailable):
                breaker.call(lambda: "duplicate probe")
        finally:
            release.set()
        assert future.result(timeout=3)
    assert breaker.open_until is None


def test_wrong_upstream_payload_becomes_503(notifications, bearer, notice, peer):
    peer(lambda *args, **kw: SimpleNamespace(status_code=200, json=lambda: ["bad response"]))
    assert notifications.test_client().post("/notifications", json=notice, headers=bearer()).status_code == 503


def test_notifications_internal_and_unavailable_errors(notifications, bearer, assert_errors):
    assert_errors(service, "search", notifications.test_client(), "/notifications/search", bearer())


def test_notification_listing_search_and_deletion(notifications, bearer, notice, peer):
    peer(verified)
    client = notifications.test_client()
    headers = bearer()
    employee = bearer(EMPLOYEE, 2, "employee")
    assert client.get("/health").status_code == 200
    created = client.post("/notifications", json=notice, headers=headers).json["data"]
    client.post("/notifications", json={**notice, "severity": "Low"}, headers=headers)
    assert client.get("/notifications/user/2", headers=employee).status_code == 200
    assert client.get("/notifications/user/1", headers=employee).status_code == 403
    assert client.get("/notifications/user/999", headers=headers).status_code == 404
    match = client.get("/notifications/search", headers=headers, query_string={
        "user_id": 2, "status": "Unread", "severity": "High", "notification_type": "Security Alert",
    })
    assert match.json["data"]["notifications"] == [created]
    path = f"/notifications/{created['id']}"
    assert client.get(path, headers=bearer(EMPLOYEE, 4, "suspended")).status_code == 403
    assert client.delete(path, headers=headers).status_code == 200
    assert client.delete(path, headers=headers).status_code == 404
