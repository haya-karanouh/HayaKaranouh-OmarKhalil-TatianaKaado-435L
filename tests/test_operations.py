"""Enhancement execution for every service and limiter boundary conditions."""
from types import SimpleNamespace
import requests
import pytest
from common.operations import DEPENDENCIES, RateLimiter


def test_limiter_boundary_and_recovery():
    now = [100.0]
    limiter = RateLimiter(2, 10, clock=lambda: now[0])
    assert limiter.allow('client') == (True, 0)
    assert limiter.allow('client') == (True, 0)
    assert limiter.allow('client') == (False, 10)
    now[0] = 110
    assert limiter.allow('client') == (True, 0)


def test_limiter_capacity_cannot_reset_active_clients():
    limiter = RateLimiter(1, 60, capacity=1, clock=lambda: 0)
    assert limiter.allow('a')[0]
    assert not limiter.allow('b')[0]
    assert not limiter.allow('a')[0]


@pytest.mark.parametrize('limit,window', [(0, 1), (1, 0), (-1, 10)])
def test_invalid_configuration(limit, window):
    with pytest.raises(ValueError):
        RateLimiter(limit, window)


def test_rate_limit_and_health_exemption(service_name, app_factory, monkeypatch):
    monkeypatch.setenv(f'{service_name.upper()}_RATE_LIMIT', '2')
    client = app_factory(service_name).test_client()
    assert client.get('/missing').status_code == 404
    assert client.get('/missing').status_code == 404
    response = client.get('/missing', headers={'X-Forwarded-For': 'attacker-controlled'})
    assert response.status_code == 429
    assert int(response.headers['Retry-After']) > 0
    assert client.get('/health').status_code == 200
    assert client.get('/missing', environ_base={'REMOTE_ADDR': '127.0.0.2'}).status_code == 404


def test_readiness_healthy(service_name, app_factory, monkeypatch):
    import common.operations
    monkeypatch.setattr(common.operations.requests, 'get', lambda *a, **kw: SimpleNamespace(status_code=200, json=lambda: {'status': 'success'}))
    monkeypatch.setattr('common.service_client.call_service', lambda *a, **kw: SimpleNamespace(status_code=200, raise_for_status=lambda: None, json=lambda: {'status': 'success'}))
    response = app_factory(service_name).test_client().get('/ready')
    assert response.status_code == 200
    if service_name != 'assets':
        assert all(response.json['data']['checks'].values())


def test_readiness_dependency_failure(service_name, app_factory, monkeypatch):
    import common.operations
    def unavailable(*a, **kw):
        raise requests.Timeout('simulated dependency outage')
    monkeypatch.setattr(common.operations.requests, 'get', unavailable)
    monkeypatch.setattr('common.service_client.call_service', unavailable)
    response = app_factory(service_name).test_client().get('/ready')
    assert response.status_code == (503 if DEPENDENCIES[service_name] else 200)
