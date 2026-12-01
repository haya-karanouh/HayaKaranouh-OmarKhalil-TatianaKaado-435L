import importlib

import bcrypt
import pytest

from common.auth import create_token
from common.constants import ADMIN, AUDITOR, EMPLOYEE, SERVICE
from common.db import db
from common.models import User


@pytest.fixture
def make_app(monkeypatch):
    monkeypatch.setattr("common.service_client.log_event", lambda *args: None)

    def factory(service, **config):
        module = importlib.import_module(f"services.{service}.app")
        monkeypatch.setattr(f"services.{service}.service.log_event", lambda *args: None)
        app = module.create_app({
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": "sqlite://",
            **config,
        })
        with app.app_context():
            db.create_all()
            password = bcrypt.hashpw(b"Example123", bcrypt.gensalt(rounds=4)).decode()
            db.session.add_all([
                User(id=user_id, username=username, full_name=username.title(),
                     email=f"{username}@example.test", password_hash=password,
                     department="Engineering", role=role, account_status=status)
                for user_id, username, role, status in (
                    (1, "admin", ADMIN, "Active"),
                    (2, "employee", EMPLOYEE, "Active"),
                    (3, "auditor", AUDITOR, "Active"),
                    (4, "suspended", EMPLOYEE, "Suspended"),
                )
            ])
            db.session.commit()
        return app

    return factory


@pytest.fixture
def bearer():
    def headers(role=ADMIN, user_id=1, username="admin"):
        if role == SERVICE:
            user_id, username = None, "internal-service"
        return {"Authorization": f"Bearer {create_token({'id': user_id, 'username': username, 'role': role})}"}

    return headers


@pytest.fixture
def assert_errors(monkeypatch):
    """Exercise the two exception handlers without adding a fault endpoint."""
    import sqlite3

    from sqlalchemy.exc import OperationalError

    def check(target, method, client, path, headers):
        def broken(*args):
            raise RuntimeError("private runtime details")

        monkeypatch.setattr(target, method, broken)
        response = client.get(path, headers=headers)
        assert (response.status_code, response.json) == (
            500, {"status": "error", "message": "Internal server error"},
        )

        def unavailable(*args):
            cause = sqlite3.OperationalError("private database details")
            cause.sqlite_errorcode = sqlite3.SQLITE_BUSY
            raise OperationalError("private statement", {}, cause)

        monkeypatch.setattr(target, method, unavailable)
        response = client.get(path, headers=headers)
        assert (response.status_code, response.json) == (
            503, {"status": "error", "message": "Database temporarily unavailable"},
        )

    return check
