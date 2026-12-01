import pytest
from werkzeug.exceptions import TooManyRequests

from common.constants import AUDITOR, EMPLOYEE, SERVICE
from common.errors import ValidationError
from services.users.rate_limit import LoginRateLimiter
from services.users.routes import service
from services.users.service import UsersService


@pytest.fixture
def users(make_app):
    return make_app("users")


def test_login_and_account_states(users):
    client = users.test_client()
    response = client.post("/users/login", json={"email": "admin@example.test", "password": "Example123"})
    assert response.status_code == 200
    assert response.json["data"]["token"]
    assert "password_hash" not in response.json["data"]["user"]
    assert response.json["data"]["user"]["last_login"]
    assert client.post("/users/login", json={"username": "admin", "password": "wrong"}).status_code == 401
    assert client.post("/users/login", json={"username": "suspended", "password": "Example123"}).status_code == 403


@pytest.mark.parametrize("password", [False, 1234, "é" * 37])
def test_login_rejects_non_bcrypt_inputs(users, password):
    with users.app_context(), pytest.raises(ValidationError, match="at most 72 UTF-8 bytes"):
        UsersService().login({"username": "admin", "password": password})


def test_registration_defaults_to_employee_and_rejects_duplicates(users):
    client = users.test_client()
    data = {"full_name": "New User", "username": "newuser", "email": "new@example.test",
            "password": "Example123", "department": "Engineering", "role": "Security Administrator"}
    result = client.post("/users/register", json=data)
    assert result.status_code == 201
    assert result.json["data"]["role"] == EMPLOYEE
    assert client.post("/users/register", json=data).status_code == 409


def test_users_summary_and_http_errors(users, bearer):
    client = users.test_client()
    assert client.get("/users").status_code == 401
    assert client.get("/users", headers=bearer(EMPLOYEE, 2, "employee")).status_code == 403
    assert client.get("/users/missing", headers=bearer()).status_code == 404
    assert client.get("/users?role=unsupported", headers=bearer()).status_code == 400
    assert client.post("/users/login", data="{", content_type="application/json").status_code == 400
    response = client.get("/users", query_string={"role": AUDITOR}, headers=bearer())
    assert response.status_code == 200
    summary, = response.json["data"]["users"]
    assert summary["username"] == "auditor"
    assert "password_hash" not in summary


def test_recipient_lookup_is_restricted_to_service_tokens(users, bearer):
    client = users.test_client()
    assert client.get("/internal/users/1", headers=bearer()).status_code == 403
    assert client.get("/internal/users/1", headers=bearer(SERVICE)).json["data"] == {"id": 1}
    assert client.get("/internal/users/100", headers=bearer(SERVICE)).status_code == 404


def test_limiter_is_bounded_and_uses_a_resettable_window():
    now = [100.0]
    limiter = LoginRateLimiter(1, 10, max_clients=1, clock=lambda: now[0])
    limiter.check("192.0.2.1")
    limiter.check("192.0.2.2")
    with pytest.raises(TooManyRequests) as blocked:
        limiter.check("192.0.2.3")
    assert blocked.value.retry_after == 10
    assert len(limiter.counts) == 2
    now[0] += 10
    limiter.check("192.0.2.3")


def test_login_throttles_by_socket_address_and_returns_retry_after(make_app):
    client = make_app("users", USERS_LOGIN_LIMIT=1).test_client()
    body = {"username": "admin", "password": "Example123"}
    assert client.post("/users/login", json=body).status_code == 200
    result = client.post("/users/login", json=body, headers={"X-Forwarded-For": "192.0.2.1"})
    assert result.status_code == 429
    assert int(result.headers["Retry-After"]) > 0
    assert client.post("/users/login", json=body, environ_overrides={"REMOTE_ADDR": "192.0.2.1"}).status_code == 200


def test_users_internal_and_unavailable_errors(users, bearer, assert_errors):
    assert_errors(service, "list_users", users.test_client(), "/users", bearer())


def test_employee_can_update_self_but_cannot_change_role(users, bearer):
    client = users.test_client()
    employee = bearer(EMPLOYEE, 2, "employee")
    result = client.put("/users/2", json={"department": "Operations"}, headers=employee)
    assert result.status_code == 200
    assert result.json["data"]["department"] == "Operations"
    assert client.put("/users/2", json={"role": AUDITOR}, headers=employee).status_code == 403
    assert client.put("/users/1", json={"department": "Operations"}, headers=employee).status_code == 403
    assert client.get("/users/admin", headers=employee).status_code == 403
    assert client.get("/users/employee", headers=employee).json["data"]["id"] == 2


def test_admin_validation_and_deletion(users, bearer):
    client = users.test_client()
    headers = bearer()
    assert client.put("/users/2", json={"email": "not-an-email"}, headers=headers).status_code == 400
    assert client.put("/users/2", json={"username": "admin"}, headers=headers).status_code == 409
    assert client.put("/users/2", json={"account_status": "unknown"}, headers=headers).status_code == 400
    assert client.put("/users/2", json={"account_status": "Inactive"}, headers=headers).status_code == 200
    assert client.delete("/users/2", headers=headers).status_code == 200
    assert client.delete("/users/2", headers=headers).status_code == 404


def test_login_accepts_optional_blank_username_with_email(users):
    response = users.test_client().post("/users/login", json={
        "username": "", "email": "admin@example.test", "password": "Example123",
    })
    assert response.status_code == 200
