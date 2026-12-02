"""Isolated test configuration: no demonstration database or real HTTP writes."""
import importlib
import os
from types import SimpleNamespace

os.environ['JWT_SECRET'] = 'isolated-test-signing-key-at-least-32-bytes'
os.environ.pop('JWT_SECRET_FILE', None)
os.environ['RATE_LIMIT'] = '100000'

import pytest
from common.auth import create_token
from common.constants import ADMIN, EMPLOYEE
from common.db import db
from common.models import Asset, User

SERVICES = ['threats', 'reports', 'vulnerabilities']


def pytest_addoption(parser):
    parser.addoption('--service', choices=SERVICES, default=None)


def pytest_generate_tests(metafunc):
    if 'service_name' in metafunc.fixturenames:
        selected = metafunc.config.getoption('--service')
        metafunc.parametrize('service_name', [selected] if selected else SERVICES)


def pytest_collection_modifyitems(config, items):
    selected = config.getoption('--service')
    if not selected:
        return
    keep, drop = [], []
    for item in items:
        filename = item.path.name
        matches = filename in ('test_contracts.py', 'test_operations.py', 'test_secure_config.py', f'test_{selected}.py')
        if filename == 'test_tatiana_services.py':
            owned = ('critical_threat', 'supported_hash') if selected == 'threats' else ('cvss', 'vulnerability') if selected == 'vulnerabilities' else ('report_source',)
            matches = any(part in item.name for part in owned)
        (keep if matches else drop).append(item)
    items[:] = keep
    config.hook.pytest_deselected(items=drop)


@pytest.fixture
def app_factory(monkeypatch, tmp_path):
    import common.config
    import common.service_client
    monkeypatch.setattr(common.config, 'DATABASE_URL', f'sqlite:///{tmp_path / "test.db"}')
    monkeypatch.setattr(common.service_client, 'log_event', lambda *a, **kw: None)
    def remote(method, service, path, **kwargs):
        rows = {'users': [{'id': 1, 'role': ADMIN}, {'id': 2, 'role': 'Security Analyst'}],
                'assets': [{'id': 1, 'name': 'Test asset', 'status': 'Active', 'criticality': 'Low', 'asset_type': 'Server'}],
                'incidents': [], 'threats': [], 'logs': [], 'vulnerabilities': [], 'notifications': [], 'playbooks': []}
        return SimpleNamespace(status_code=200, json=lambda: {'status': 'success', 'data': {service: rows[service]}})
    for name in SERVICES:
        module = importlib.import_module(f'services.{name}.service')
        for helper in ('log_event', 'notify'):
            if hasattr(module, helper):
                monkeypatch.setattr(module, helper, lambda *a, **kw: None)
        if hasattr(module, 'call_service'):
            monkeypatch.setattr(module, 'call_service', remote)
    created = []
    def factory(name):
        app = importlib.import_module(f'services.{name}.app').create_app()
        app.config.update(TESTING=True)
        if not created:
            with app.app_context():
                db.create_all()
                db.session.add_all([
                    User(id=1, full_name='Admin', username='admin', email='admin@example.test', password_hash='unused', department='Security', role=ADMIN),
                    User(id=2, full_name='Analyst', username='analyst', email='analyst@example.test', password_hash='unused', department='Security', role='Security Analyst'),
                    User(id=3, full_name='Employee', username='employee', email='employee@example.test', password_hash='unused', department='IT', role=EMPLOYEE),
                ])
                db.session.commit()
                db.session.add(Asset(id=1, name='Test asset', asset_type='Server', owner_id=1, department='Security', location='Lab', criticality='Low'))
                db.session.commit()
        created.append(app)
        return app
    yield factory
    for app in created:
        with app.app_context():
            db.session.remove()
            db.engine.dispose()


@pytest.fixture
def auth():
    def headers(role=ADMIN, user_id=1, username='admin'):
        return {'Authorization': 'Bearer ' + create_token({'id': user_id, 'username': username, 'role': role})}
    return headers
