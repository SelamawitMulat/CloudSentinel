import io
import json
import app as backend


def setup_function():
    backend.DB_PATH = backend.BASE_DIR / "test-cloudsentinel.db"
    backend.init_db()
    with backend.connect() as db:
        db.execute("DELETE FROM incident_updates"); db.execute("DELETE FROM incidents"); db.execute("DELETE FROM alerts"); db.execute("DELETE FROM events")
        db.execute("UPDATE rules SET enabled=1")


def test_health_and_database():
    client=backend.create_app().test_client()
    assert client.get("/api/health").json["status"] == "ok"
    with backend.connect() as db: assert db.execute("SELECT COUNT(*) FROM rules").fetchone()[0] == 4


def test_import_and_duplicate_detection():
    client=backend.create_app().test_client()
    event={"event_id":"x1","timestamp":"2026-01-01T00:00:00Z","event_type":"FailedLogin","actor":"alice","status":"failed"}
    for i in range(5):
        event["event_id"]=f"x{i}"
        backend.ingest([event])
    with backend.connect() as db: assert db.execute("SELECT COUNT(*) FROM alerts WHERE rule_id='failed-login-burst'").fetchone()[0] >= 1
    data=json.dumps([event]).encode()
    response=client.post("/api/events/import",data={"file":(io.BytesIO(data),"events.json")},content_type="multipart/form-data")
    assert response.status_code == 201 and response.json["duplicates"] == 1


def test_alert_update_and_incident():
    backend.ingest([{"event_id":"p1","event_type":"AttachPolicy","actor":"alice"}])
    client=backend.create_app().test_client(); alert=client.get("/api/alerts").json[0]
    assert client.patch(f"/api/alerts/{alert['id']}",json={"status":"acknowledged"}).json["status"] == "acknowledged"
    created=client.post("/api/incidents",json={"title":"Review role change","severity":"high"})
    assert created.status_code == 201
    incident_id=created.json["id"]
    assert client.patch(f"/api/incidents/{incident_id}",json={"status":"investigating"}).status_code == 200
    assert client.post(f"/api/incidents/{incident_id}/updates",json={"note":"Reviewed source event"}).status_code == 201
    assert client.get(f"/api/incidents/{incident_id}/updates").json[0]["note"] == "Reviewed source event"


def test_csv_import_and_invalid_event():
    client=backend.create_app().test_client()
    csv_data=b"event_id,timestamp,event_type,actor,status\ncsv-1,2026-01-01T00:00:00Z,ConsoleLogin,bob,success\n"
    response=client.post("/api/events/import",data={"file":(io.BytesIO(csv_data),"events.csv")},content_type="multipart/form-data")
    assert response.status_code == 201 and response.json["inserted"] == 1
    bad=client.post("/api/events/import",data={"file":(io.BytesIO(b"[{bad json]"),"events.json")},content_type="multipart/form-data")
    assert bad.status_code == 400
    try:
        backend.normalize({"timestamp":"not-a-time","event_type":"Login","actor":"bob"})
        assert False, "invalid timestamp should be rejected"
    except ValueError:
        pass


def test_rule_toggle_and_dashboard_aggregation():
    client=backend.create_app().test_client()
    assert client.patch("/api/rules/privilege-change",json={"enabled":False}).json["enabled"] is False
    backend.ingest([{"event_id":"disabled-rule","event_type":"AttachPolicy","actor":"alice"}])
    assert all(a["rule_id"] != "privilege-change" for a in client.get("/api/alerts").json)
    backend.ingest([{"event_id":"normal-event","event_type":"GetObject","actor":"alice"}])
    assert client.get("/api/dashboard").json["metrics"]["events"] == 2


def test_demo_reset_preserves_imported_events():
    client=backend.create_app().test_client()
    backend.ingest([{"event_id":"demo-reset","event_type":"GetObject","actor":"sim"}],"simulated")
    backend.ingest([{"event_id":"import-keep","event_type":"GetObject","actor":"importer"}],"imported")
    result=client.post("/api/demo/reset")
    assert result.status_code == 200 and result.json["removed"] == 1
    assert [e["event_id"] for e in client.get("/api/events").json] == ["import-keep"]
    assert backend.seed_data() == 358
    with backend.connect() as db:
        assert db.execute("SELECT COUNT(*) FROM events WHERE source='imported'").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM events WHERE source='simulated'").fetchone()[0] == 358
