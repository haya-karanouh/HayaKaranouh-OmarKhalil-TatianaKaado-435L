import pytest
from common.errors import ValidationError
from services.threats.service import ThreatsService

BODY = dict(threat_type='Domain', threat_value='Threat.Example.', description='Indicator', severity='Low', source='Tests')


def test_normalization_duplicate_literal_search_and_delete(app_factory, auth):
    client = app_factory('threats').test_client()
    response = client.post('/threats', json=BODY, headers=auth())
    assert response.status_code == 201
    assert response.json['data']['threat_value'] == 'threat.example'
    assert client.post('/threats', json=BODY, headers=auth()).status_code == 409
    assert client.get('/threats/search?threat_value=%25', headers=auth()).json['data']['threats'] == []
    path = '/threats/' + str(response.json['data']['id'])
    assert client.put(path, json={'description': 'Updated'}, headers=auth()).status_code == 200
    assert client.delete(path, headers=auth()).status_code == 200
    assert client.get(path, headers=auth()).status_code == 404


@pytest.mark.parametrize('kind,value', [('Domain', '-invalid.test'), ('IP Address', '999.1.1.1'), ('File Hash', 'a'*31)])
def test_indicator_validation(kind, value):
    with pytest.raises(ValidationError):
        ThreatsService.validate({'threat_type': kind, 'threat_value': value})
