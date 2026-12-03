from importlib import import_module

import pytest

from common import config
from common.auth import create_token
from common.constants import ADMIN, EMPLOYEE
from common.db import db
from common.models import Asset, Incident, Playbook, User


@pytest.fixture
def scenario(request, monkeypatch):
    monkeypatch.setattr(config, "DATABASE_URL", "sqlite://")
    monkeypatch.setattr("common.auth.JWT_SECRET", "test-only-signing-key-with-32-bytes")
    monkeypatch.setattr("common.service_client.log_event", lambda *a, **kw: None)
    name = request.module.SERVICE
    module = import_module(f"services.{name}.app")
    service_module = import_module(f"services.{name}.service")
    monkeypatch.setattr(service_module, "log_event", lambda *a, **kw: None)
    app = module.create_app()
    app.config["TESTING"] = True
    with app.app_context():
        db.create_all()
        db.session.add(User(id=1, username="test", full_name="Test User", email="test@example.test",
                            password_hash="unused", department="IT", role=ADMIN))
        db.session.flush()
        db.session.add(Asset(id=1, name="Gateway", asset_type="Server", department="IT",
                             owner_id=1, location="Lab", criticality="High"))
        db.session.flush()
        db.session.add(Incident(id=1, title="Test incident", description="Synthetic", category="Other",
                                severity="High", reporter_id=1, asset_id=1))
        db.session.add(Playbook(id=1, name="Test playbook", description="Synthetic",
                               incident_category="Other", severity="High", created_by=1))
        db.session.commit()
        yield app.test_client()
        db.session.remove()
        db.engine.dispose()


@pytest.fixture
def admin(scenario):
    return auth(ADMIN)


@pytest.fixture
def employee(scenario):
    return auth(EMPLOYEE)


def auth(role):
    token = create_token({"id": 1, "username": "test", "role": role})
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def failure(monkeypatch, request):
    routes = import_module(f"services.{request.module.SERVICE}.routes")

    def configure(error):
        def fail(*args, **kwargs):
            raise error

        monkeypatch.setattr(routes.service, "list", fail)

    return configure
