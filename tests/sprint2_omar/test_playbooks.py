import sqlite3

import pytest
from sqlalchemy.exc import OperationalError

from common.errors import ValidationError
from services.playbooks.service import PlaybooksService

SERVICE = "playbooks"
PATH = "/playbooks"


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


def test_action_sequence_and_boundaries(scenario, admin):
    target = f"{PATH}/1/actions"
    with pytest.raises(ValidationError, match="positive integer"):
        PlaybooksService().add_action(1, {"description": "Review", "step_number": True}, {"user_id": 1})
    assert scenario.post(target, headers=admin, json={"step_number": 1, "description": "Review"}).status_code == 201
    assert scenario.post(target, headers=admin, json={"step_number": 1, "description": "Review"}).status_code == 409
    second = scenario.post(target, headers=admin, json={"step_number": 2, "description": "Close"})
    assert second.status_code == 201
    action_id = second.json["data"]["id"]
    assert scenario.put(f"/actions/{action_id}/status", headers=admin,
                        json={"status": "In Progress"}).status_code == 400


def test_versioned_pagination_and_legacy_contract(scenario, admin, employee):
    legacy = scenario.get(PATH, headers=admin).json["data"]["playbooks"]
    path = "/api/v2/playbooks"
    result = scenario.get(f"{path}?limit=1", headers=admin)
    assert result.status_code == 200
    assert result.json["data"] == {
        "total": 1, "limit": 1, "offset": 0,
        "items": [{"id": legacy[0]["id"], "name": "Test playbook", "severity": "High",
                   "incident_category": "Other"}],
    }
    assert legacy[0]["description"] == "Synthetic"
    assert scenario.get(f"{path}?offset=1", headers=admin).json["data"]["items"] == []
    for query in ("limit=0", "limit=101", "offset=-1", "limit=one", "limit=2&limit=3"):
        assert scenario.get(f"{path}?{query}", headers=admin).status_code == 400
    assert scenario.get(path, headers=employee).status_code == 403


def test_complete_action_and_delete_playbook(scenario, admin):
    created = scenario.post(PATH, headers=admin, json={
        "name": "Response procedure", "description": "Synthetic", "incident_category": "Other", "severity": "High",
    })
    assert created.status_code == 201
    target = f"{PATH}/{created.json['data']['id']}"
    action = scenario.post(f"{target}/actions", headers=admin, json={"step_number": 1, "description": "Review"})
    assert action.status_code == 201
    action_id = action.json["data"]["id"]
    transition = f"/actions/{action_id}/status"
    assert scenario.put(transition, headers=admin, json={"status": "In Progress"}).status_code == 200
    completed = scenario.put(transition, headers=admin, json={"status": "Completed"})
    assert completed.status_code == 200
    assert completed.json["data"]["completed_at"]
    assert scenario.get(target, headers=admin).json["data"]["actions"][0]["status"] == "Completed"
    deleted = scenario.delete(target, headers=admin)
    assert deleted.status_code == 200
    assert scenario.put(transition, headers=admin, json={"status": "Completed"}).status_code == 404
