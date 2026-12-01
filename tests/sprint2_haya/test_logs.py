from datetime import datetime

import pytest

from common.constants import AUDITOR, EMPLOYEE
from common.db import db
from common.errors import ValidationError
from common.models import Log
from services.logs.indexes import install_indexes
from services.logs.routes import service


@pytest.fixture
def logs(make_app):
    return make_app("logs")


@pytest.fixture
def entry():
    return {"user_id": 1, "action": "LOGIN_SUCCESS", "description": "Test entry",
            "severity": "Information", "related_service": "users"}


def test_create_search_and_immutable_records(logs, bearer, entry):
    client = logs.test_client()
    created = client.post("/logs", json=entry, headers=bearer())
    assert created.status_code == 201
    record = created.json["data"]
    found = client.get("/logs/search", query_string={"date": record["timestamp"][:10], "user_id": 1},
                       headers=bearer(AUDITOR, 3, "auditor"))
    assert found.json["data"]["logs"] == [record]
    assert client.put(f"/logs/{record['id']}", json=entry, headers=bearer()).status_code == 405
    assert client.delete(f"/logs/{record['id']}", headers=bearer()).status_code == 200
    assert client.get(f"/logs/{record['id']}", headers=bearer()).status_code == 404


@pytest.mark.parametrize("query", [{"date": "2026-02-29"}, {"date": "2026-1-11"},
                                    {"user_id": "0"}, {"severity": "unknown"}, {"extra": "value"}])
def test_search_rejects_invalid_filters(logs, query):
    with logs.app_context(), pytest.raises(ValidationError):
        service.search(query)


def test_logs_http_errors(logs, bearer, entry):
    client = logs.test_client()
    assert client.get("/logs").status_code == 401
    assert client.get("/logs", headers=bearer(EMPLOYEE, 2, "employee")).status_code == 403
    assert client.post("/logs", json={**entry, "related_service": []}, headers=bearer()).status_code == 400
    assert client.post("/logs", json={**entry, "user_id": 102}, headers=bearer()).status_code == 404
    assert client.get("/logs/user/102", headers=bearer()).status_code == 404


def test_legacy_sqlite_index_preserves_date_boundaries_and_order(logs, entry):
    with logs.app_context():
        with db.engine.begin() as connection:
            connection.exec_driver_sql("DROP INDEX ix_logs_calendar_date")
        for stamp in (datetime(2026, 12, 1), datetime(2026, 12, 1),
                      datetime(2026, 12, 1, 23, 59, 59, 999999), datetime(2026, 12, 2)):
            db.session.add(Log(**entry, timestamp=stamp))
        db.session.commit()
        before = service.search({"date": "2026-12-01"})
        assert [record["id"] for record in before] == [3, 2, 1]
        db.session.remove()
        install_indexes(db.engine)
        install_indexes(db.engine)
        assert service.search({"date": "2026-12-01"}) == before
        plan = db.session.connection().exec_driver_sql(
            "EXPLAIN QUERY PLAN SELECT id FROM logs WHERE date(timestamp)=? ORDER BY timestamp DESC, id DESC",
            ("2026-12-01",),
        ).all()
        assert "INDEX ix_logs_calendar_date" in plan[0][3]


def test_logs_internal_and_unavailable_errors(logs, bearer, assert_errors):
    assert_errors(service, "list_logs", logs.test_client(), "/logs", bearer())


def test_log_collections_and_combined_filters(logs, bearer, entry):
    client = logs.test_client()
    assert client.get("/health").status_code == 200
    assert client.get("/logs?unused=1", headers=bearer()).json["data"] == {"logs": []}
    created = client.post("/logs", json=entry, headers=bearer()).json["data"]
    client.post("/logs", json={**entry, "severity": "Warning"}, headers=bearer())
    result = client.get("/logs/search", headers=bearer(), query_string={
        "user_id": 1, "related_service": "users", "action": "LOGIN_SUCCESS", "severity": "Information",
    })
    assert result.json["data"]["logs"] == [created]
    assert len(client.get("/logs/user/1", headers=bearer()).json["data"]["logs"]) == 2
    assert client.get("/logs/user/4", headers=bearer()).json["data"]["logs"] == []
