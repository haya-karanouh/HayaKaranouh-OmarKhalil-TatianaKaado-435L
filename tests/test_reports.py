from types import SimpleNamespace
import pytest
import requests
from common.constants import SERVICE
from services.reports.service import ReportsService


def test_all_reports_and_internal_role_rejection(app_factory, auth):
    client = app_factory('reports').test_client()
    for name in ['summary', 'assets', 'incidents', 'threats', 'vulnerabilities', 'activity']:
        assert client.get('/reports/'+name, headers=auth()).status_code == 200
    assert client.get('/reports/summary', headers=auth(SERVICE)).status_code == 403


@pytest.mark.parametrize('failure', ['timeout','http','payload'])
def test_dependency_failures(app_factory, auth, monkeypatch, failure):
    client = app_factory('reports').test_client()
    def bad(*a, **kw):
        if failure == 'timeout':
            raise requests.Timeout('test outage')
        return SimpleNamespace(status_code=503 if failure == 'http' else 200, json=lambda: {'data': {'assets': 'bad'}})
    monkeypatch.setattr('services.reports.service.call_service', bad)
    assert client.get('/reports/assets', headers=auth()).status_code == 503


def test_activity_ties_and_counts(monkeypatch):
    rows = [{'action': x} for x in ['LOGIN_FAILED','LOGIN_SUCCESS','Z','A']]
    monkeypatch.setattr(ReportsService, 'fetch', staticmethod(lambda source: rows))
    data = ReportsService().activity()
    assert data['login_attempts'] == 2
    assert data['failed_logins'] == 1
    assert [x['action'] for x in data['top_actions']] == ['A','LOGIN_FAILED','LOGIN_SUCCESS','Z']
