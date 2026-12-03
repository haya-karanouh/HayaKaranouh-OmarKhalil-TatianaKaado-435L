"""Each service must preserve the JSON HTTP contract, including failure isolation."""
import pytest
from common.constants import EMPLOYEE
from common.db import db

PATHS = {'reports': '/reports/summary', 'notifications': '/notifications/search'}


def test_health(service_name, app_factory):
    response = app_factory(service_name).test_client().get('/health')
    assert response.status_code == 200
    assert response.json['data']['service'] == service_name


def test_missing_authentication(service_name, app_factory):
    response = app_factory(service_name).test_client().get(PATHS.get(service_name, '/' + service_name))
    assert response.status_code == 401
    assert response.json['status'] == 'error'


def test_wrong_role(service_name, app_factory, auth):
    response = app_factory(service_name).test_client().get(PATHS.get(service_name, '/' + service_name), headers=auth(EMPLOYEE, 3, 'employee'))
    assert response.status_code == 403


def test_unknown_route(service_name, app_factory):
    response = app_factory(service_name).test_client().get('/does-not-exist')
    assert response.status_code == 404
    assert response.is_json


def test_invalid_input(service_name, app_factory, auth):
    client = app_factory(service_name).test_client()
    if service_name == 'reports':
        response = client.get('/reports/summary?unsupported=1', headers=auth())
    else:
        path = '/users/register' if service_name == 'users' else '/' + service_name
        response = client.post(path, json={}, headers=auth())
    assert response.status_code == 400
    assert response.json['status'] == 'error'


def test_unexpected_error_is_sanitized(service_name, app_factory):
    app = app_factory(service_name)
    def fail():
        raise RuntimeError('sensitive-secret-must-not-leak')
    app.add_url_rule('/_test/fail', view_func=fail)
    response = app.test_client().get('/_test/fail')
    assert response.status_code == 500
    assert response.json == {'status': 'error', 'message': 'Internal server error'}


def test_readiness_missing_schema(service_name, app_factory, monkeypatch):
    app = app_factory(service_name)
    import common.operations
    monkeypatch.setattr(common.operations.requests, 'get', lambda *a, **kw: type('R', (), {'status_code': 200, 'json': lambda self: {'status': 'success'}})())
    with app.app_context():
        db.drop_all()
    response = app.test_client().get('/ready')
    assert response.status_code == 503
    if service_name != 'assets':
        assert response.json['data']['checks']['database'] is False
