import sqlite3

import pytest
from sqlalchemy.exc import OperationalError

from common.errors import ValidationError
from services.incidents.service import IncidentsService

SERVICE = "incidents"
PATH = "/incidents"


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


def test_asset_id_filter_and_workflow(scenario, admin, monkeypatch):
    monkeypatch.setattr("services.incidents.service.notify", lambda *a, **kw: None)
    assert scenario.get(f"{PATH}?asset_id=1", headers=admin).json["data"]["incidents"][0]["id"] == 1
    assert scenario.get(f"{PATH}?asset_id=2", headers=admin).json["data"]["incidents"] == []
    with pytest.raises(ValidationError, match="positive integer"):
        IncidentsService.positive_id(True, "asset_id")
    assert scenario.put(f"{PATH}/1/status", headers=admin, json={"status": "Closed"}).status_code == 400
    changed = scenario.put(f"{PATH}/1/status", headers=admin, json={"status": "Under Investigation"})
    assert changed.status_code == 200
    assert changed.json["data"]["status"] == "Under Investigation"


def test_analytics_and_access_control(scenario, admin, employee):
    result = scenario.get(f"{PATH}/analytics", headers=admin)
    assert result.status_code == 200
    data = result.json["data"]
    assert data["total"] == data["by_severity"]["High"] == data["by_status"]["Open"] == 1
    assert data["by_status"]["Closed"] == 0
    assert scenario.get(f"{PATH}/analytics", headers=employee).status_code == 403


def test_create_assign_and_note(scenario, admin, monkeypatch):
    from types import SimpleNamespace
    from common.constants import ANALYST

    def peer(method, service, path, **kwargs):
        assert method == "GET"
        data = {"users": [{"id": 1, "role": ANALYST}]} if service == "users" else {"id": 1}
        return SimpleNamespace(status_code=200, json=lambda: {"data": data})

    monkeypatch.setattr("services.incidents.service.call_service", peer)
    monkeypatch.setattr("services.incidents.service.notify", lambda *a, **kw: None)
    created = scenario.post(PATH, headers=admin, json={
        "title": "Suspicious activity", "description": "Synthetic event", "category": "Other",
        "severity": "Medium", "asset_id": 1,
    })
    assert created.status_code == 201
    target = f"{PATH}/{created.json['data']['id']}"
    assert scenario.put(f"{target}/assign", headers=admin, json={"analyst_id": 1}).status_code == 200
    assert scenario.post(f"{target}/notes", headers=admin, json={"content": "Reviewed"}).status_code == 201
    item = scenario.get(target, headers=admin).json["data"]
    assert item["assigned_analyst_id"] == 1
    assert item["investigation_notes"][0]["content"] == "Reviewed"
