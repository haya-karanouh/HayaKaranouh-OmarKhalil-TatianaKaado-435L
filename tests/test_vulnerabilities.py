import pytest
from common.errors import ValidationError
from services.vulnerabilities.service import VulnerabilitiesService

BODY = dict(title='Finding', description='Test', cve_id='CVE-2026-1234', cvss_score=7.5, severity='High', asset_id=1, discovery_source='Tests')


def test_lifecycle_missing_asset_and_delete(app_factory, auth):
    client = app_factory('vulnerabilities').test_client()
    assert client.post('/vulnerabilities', json={**BODY, 'asset_id': 99999}, headers=auth()).status_code == 404
    result = client.post('/vulnerabilities', json=BODY, headers=auth())
    assert result.status_code == 201
    path = '/vulnerabilities/' + str(result.json['data']['id'])
    assert client.put(path, json={'status': 'Closed'}, headers=auth()).status_code == 400
    for status in ['Under Investigation', 'In Progress', 'Resolved', 'Closed']:
        result = client.put(path, json={'status': status}, headers=auth())
        assert result.status_code == 200
    assert result.json['data']['resolved_at']
    assert client.delete(path, headers=auth()).status_code == 200
    assert client.get(path, headers=auth()).status_code == 404


@pytest.mark.parametrize('score,severity', [(0,'Low'), (3.9,'Low'), (4,'Medium'), (6.9,'Medium'), (7,'High'), (8.9,'High'), (9,'Critical'), (10,'Critical')])
def test_cvss_boundaries(score, severity):
    VulnerabilitiesService.validate({'cvss_score': score, 'severity': severity})
    with pytest.raises(ValidationError):
        VulnerabilitiesService.validate({'cvss_score': score, 'severity': 'Medium' if severity != 'Medium' else 'Low'})


def test_list_serialization_filters_and_empty_results(app_factory, auth):
    client = app_factory('vulnerabilities').test_client()
    created = client.post('/vulnerabilities', json=BODY, headers=auth()).json['data']
    response = client.get('/vulnerabilities/search?asset_id=1&severity=High', headers=auth())
    assert response.status_code == 200
    rows = response.json['data']['vulnerabilities']
    assert rows == [created]
    assert client.get('/vulnerabilities/search?cve_id=CVE-2026-9999', headers=auth()).json['data']['vulnerabilities'] == []
    for query in ['asset_id=-1', 'asset_id=invalid', 'severity=invalid', 'cve_id=invalid', 'status=invalid']:
        assert client.get('/vulnerabilities/search?'+query, headers=auth()).status_code == 400
