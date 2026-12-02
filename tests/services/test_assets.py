import sqlite3

import pytest
from sqlalchemy.exc import OperationalError

from common.errors import ValidationError
from services.assets.service import AssetsService

SERVICE = "assets"
PATH = "/assets"


def test_status_codes(scenario, admin, employee, failure):
    ok = scenario.get(PATH, headers=admin)
    assert ok.status_code == 200
    assert len(ok.json["data"][SERVICE]) == 1

    for response, expected in [
        (scenario.post(PATH, data="{", content_type="application/json", headers=admin), 400),
        (scenario.get(PATH), 401),
        (scenario.get(PATH, headers={"Authorization": "Bearer invalid"}), 401),
        (scenario.get(PATH, headers=employee), 403),
        (scenario.get(f"{PATH}/9999", headers=admin), 404),
    ]:
        assert response.status_code == expected
        assert response.json["status"] == "error"
        assert response.json["message"]

    failure(RuntimeError("private test details"))
    response = scenario.get(PATH, headers=admin)
    assert response.status_code == 500
    assert response.json == {"status": "error", "message": "Internal server error"}

    unavailable = sqlite3.OperationalError("private database details")
    unavailable.sqlite_errorcode = sqlite3.SQLITE_BUSY
    failure(OperationalError(None, None, unavailable))
    response = scenario.get(PATH, headers=admin)
    assert response.status_code == 503
    assert response.json == {"status": "error", "message": "Database temporarily unavailable"}


def test_missing_required_fields(scenario, admin):
    assert scenario.post(PATH, json={"unexpected": "value"}, headers=admin).status_code == 400


def test_asset_search_and_invalid_ip(scenario, admin):
    result = scenario.get(f"{PATH}/search?name=Gate&criticality=High", headers=admin)
    assert [item["name"] for item in result.json["data"]["assets"]] == ["Gateway"]
    assert scenario.get(f"{PATH}/search?name=%25", headers=admin).json["data"]["assets"] == []
    with pytest.raises(ValidationError, match="valid IPv4"):
        AssetsService().validate({"ip_address": "256.0.0.1"})


def test_readiness_and_required_peer_failure(scenario, admin, monkeypatch):
    import requests

    healthy = requests.Response()
    healthy.status_code = 200
    healthy._content = b'{"status":"success"}'
    monkeypatch.setattr("common.service_client.call_service", lambda *a, **kw: healthy)
    assert scenario.get("/ready").json["data"] == {"database": "up", "users": "up"}

    def outage(*args, **kwargs):
        raise requests.Timeout("peer timeout")

    monkeypatch.setattr("common.service_client.call_service", outage)
    assert scenario.get("/ready").status_code == 503
    assert scenario.get("/health").status_code == 200
    monkeypatch.setattr("services.assets.service.call_service", outage)
    result = scenario.post(PATH, headers=admin, json={
        "name": "Router", "asset_type": "Network Device", "ip_address": "192.0.2.5",
        "department": "IT", "owner_id": 1, "criticality": "High",
    })
    assert result.status_code == 503


def test_asset_crud_with_isolated_owner_lookup(scenario, admin, monkeypatch):
    from types import SimpleNamespace

    def peer(method, service, path, **kwargs):
        assert method == "GET"
        if service == "users":
            return SimpleNamespace(status_code=200, json=lambda: {"data": {"users": [{"id": 1}]}})
        return SimpleNamespace(status_code=503)

    monkeypatch.setattr("services.assets.service.call_service", peer)
    payload = {"name": "Router", "asset_type": "Network Device", "ip_address": "192.0.2.3",
               "department": "IT", "owner_id": 1, "criticality": "High"}
    response = scenario.post(PATH, headers=admin, json=payload)
    assert response.status_code == 201
    asset = response.json["data"]
    assert asset["location"] == "Unspecified"
    target = f"{PATH}/{asset['id']}"
    assert scenario.put(target, headers=admin, json={"name": "New Router"}).status_code == 200
    result = scenario.get(target, headers=admin).json["data"]
    assert result["name"] == "New Router"
    assert result["related_incident_ids"] == result["related_vulnerabilities"] == []
    assert scenario.delete(f"{PATH}/1", headers=admin).status_code == 409
    assert scenario.delete(target, headers=admin).status_code == 200
    assert scenario.get(target, headers=admin).status_code == 404
