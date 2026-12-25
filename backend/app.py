"""CloudSentinel local API and SQLite-backed monitoring pipeline."""
from __future__ import annotations

import csv
import io
import json
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, request
from flask_cors import CORS

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("CLOUDSENTINEL_DB", BASE_DIR / "cloudsentinel.db"))
MAX_IMPORT_BYTES = 2 * 1024 * 1024

RULES = [
    ("failed-login-burst", "Repeated failed logins", "high", "Five or more failed logins for one user within 15 minutes."),
    ("privilege-change", "Privilege change", "critical", "A user or role receives elevated permissions."),
    ("public-storage", "Public storage exposure", "critical", "A storage resource is made public."),
    ("root-console-login", "Root console login", "high", "A root account signs in interactively."),
]


def connect() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS events (
          id INTEGER PRIMARY KEY, event_id TEXT UNIQUE NOT NULL, timestamp TEXT NOT NULL,
          event_type TEXT NOT NULL, actor TEXT NOT NULL, source_ip TEXT NOT NULL,
          resource TEXT NOT NULL, region TEXT NOT NULL, status TEXT NOT NULL,
          source TEXT NOT NULL DEFAULT 'simulated', details TEXT NOT NULL DEFAULT '{}'
        );
        CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
        CREATE INDEX IF NOT EXISTS idx_events_actor_type ON events(actor,event_type);
        CREATE TABLE IF NOT EXISTS alerts (
          id INTEGER PRIMARY KEY, rule_id TEXT NOT NULL, title TEXT NOT NULL,
          severity TEXT NOT NULL, description TEXT NOT NULL, event_id INTEGER REFERENCES events(id),
          status TEXT NOT NULL DEFAULT 'open', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS incidents (
          id INTEGER PRIMARY KEY, title TEXT NOT NULL, severity TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'open', description TEXT NOT NULL DEFAULT '',
          created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS incident_updates (
          id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
          note TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS rules (
          id TEXT PRIMARY KEY, name TEXT NOT NULL, severity TEXT NOT NULL,
          description TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1
        );
        """)
        for rule in RULES:
            db.execute("INSERT OR IGNORE INTO rules(id,name,severity,description) VALUES(?,?,?,?)", rule)


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def normalize(raw: dict[str, Any], source: str = "imported") -> dict[str, Any]:
    aliases = {"event_time": "timestamp", "time": "timestamp", "user": "actor", "username": "actor",
               "ip": "source_ip", "action": "event_type", "eventName": "event_type", "resource_id": "resource"}
    item = {aliases.get(str(k), str(k)): v for k, v in raw.items()}
    timestamp = str(item.get("timestamp") or now_iso())
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        timestamp = parsed.astimezone(timezone.utc).isoformat()
    except ValueError as exc:
        raise ValueError("timestamp must be ISO-8601") from exc
    event_type = str(item.get("event_type") or "unknown").strip()[:120]
    actor = str(item.get("actor") or "unknown").strip()[:120]
    status = str(item.get("status") or ("failed" if "fail" in event_type.lower() else "success")).lower()[:32]
    if not event_type or not actor:
        raise ValueError("event_type and actor are required")
    return {"event_id": str(item.get("event_id") or item.get("id") or "evt-" + __import__("uuid").uuid4().hex),
            "timestamp": timestamp, "event_type": event_type, "actor": actor,
            "source_ip": str(item.get("source_ip") or "0.0.0.0")[:64],
            "resource": str(item.get("resource") or "unknown")[:200],
            "region": str(item.get("region") or "local")[:80], "status": status,
            "source": str(item.get("source") or source)[:40],
            "details": json.dumps(item.get("details", {}), ensure_ascii=False)[:4000]}


def ingest(raw_events: list[dict[str, Any]], source: str = "imported") -> tuple[int, int]:
    inserted = duplicates = 0
    with connect() as db:
        enabled = {r["id"] for r in db.execute("SELECT id FROM rules WHERE enabled=1")}
        for raw in raw_events:
            event = normalize(raw, source)
            cur = db.execute("INSERT OR IGNORE INTO events(event_id,timestamp,event_type,actor,source_ip,resource,region,status,source,details) VALUES(:event_id,:timestamp,:event_type,:actor,:source_ip,:resource,:region,:status,:source,:details)", event)
            if not cur.rowcount:
                duplicates += 1
                continue
            inserted += 1
            event_pk = cur.lastrowid
            kind = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", event["event_type"]).lower().replace("_", " ")
            triggered = []
            if "privilege" in kind or "attach policy" in kind or "role elevated" in kind:
                triggered.append("privilege-change")
            if "public" in kind and ("bucket" in kind or "storage" in kind):
                triggered.append("public-storage")
            if "root" in event["actor"].lower() and "login" in kind:
                triggered.append("root-console-login")
            for rule_id in triggered:
                if rule_id in enabled:
                    _alert(db, rule_id, event_pk)
            if "fail" in kind and event["status"] in ("failed", "failure", "denied") and "failed-login-burst" in enabled:
                count = db.execute("SELECT COUNT(*) FROM events WHERE actor=? AND timestamp>=? AND (lower(event_type) LIKE '%login%' OR lower(event_type) LIKE '%auth%') AND (lower(status) IN ('failed','failure','denied') OR lower(event_type) LIKE '%fail%')", (event["actor"], (datetime.fromisoformat(event["timestamp"]) - timedelta(minutes=15)).isoformat())).fetchone()[0]
                if count >= 5:
                    _alert(db, "failed-login-burst", event_pk)
    return inserted, duplicates


def _alert(db: sqlite3.Connection, rule_id: str, event_pk: int) -> None:
    rule = db.execute("SELECT * FROM rules WHERE id=?", (rule_id,)).fetchone()
    event = db.execute("SELECT event_id,actor FROM events WHERE id=?", (event_pk,)).fetchone()
    exists = db.execute("SELECT 1 FROM alerts WHERE rule_id=? AND event_id=?", (rule_id, event_pk)).fetchone()
    if rule and not exists:
        stamp = now_iso()
        db.execute("INSERT INTO alerts(rule_id,title,severity,description,event_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?)", (rule_id, rule["name"], rule["severity"], f"{rule['description']} Actor: {event['actor']}.", event_pk, stamp, stamp))


def seed_data() -> int:
    with connect() as db:
        if db.execute("SELECT COUNT(*) FROM events WHERE source='simulated'").fetchone()[0]:
            return 0
    rng_events = []
    base = datetime.now(timezone.utc) - timedelta(days=7)
    users = ["maya.analyst", "sam.dev", "lee.ops", "api-service", "nora.admin"]
    types = ["ConsoleLogin", "GetObject", "ListBuckets", "DescribeInstances", "PutObject", "AssumeRole", "AccessDenied", "UpdateSecurityGroup"]
    for i in range(350):
        stamp = base + timedelta(minutes=i * 28)
        kind = types[i % len(types)]
        rng_events.append({"event_id": f"demo-{i:04d}", "timestamp": stamp.isoformat(), "event_type": kind,
            "actor": users[i % len(users)], "source_ip": f"198.51.100.{(i % 220)+1}", "resource": f"cloud/{['storage','compute','identity'][i%3]}/{i%24:02d}", "region": ["eu-west-1","us-east-1","af-south-1"][i%3], "status": "denied" if kind == "AccessDenied" and i % 3 == 0 else "success", "source": "simulated"})
    for j in range(6):
        rng_events.append({"event_id": f"demo-fail-{j}", "timestamp": (datetime.now(timezone.utc)-timedelta(minutes=2*j)).isoformat(), "event_type": "FailedLogin", "actor": "demo.suspicious", "source_ip": "203.0.113.77", "resource": "console", "region": "eu-west-1", "status": "failed", "source": "simulated"})
    rng_events += [
        {"event_id":"demo-privilege","timestamp":now_iso(),"event_type":"AttachPolicy","actor":"demo.suspicious","source_ip":"203.0.113.77","resource":"role/admin","region":"eu-west-1","status":"success","source":"simulated"},
        {"event_id":"demo-public","timestamp":now_iso(),"event_type":"MakeBucketPublic","actor":"sam.dev","source_ip":"198.51.100.18","resource":"storage/demo-data","region":"af-south-1","status":"success","source":"simulated"},
    ]
    return ingest(rng_events, "simulated")[0]


def create_app() -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_IMPORT_BYTES
    CORS(app, resources={r"/api/*": {"origins": os.environ.get("FRONTEND_ORIGIN", "http://localhost:5173")}})
    init_db()

    @app.get("/api/health")
    def health(): return jsonify({"status":"ok", "service":"CloudSentinel", "data_mode":"local simulated/imported"})

    @app.get("/api/dashboard")
    def dashboard():
        with connect() as db:
            total = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            alerts = db.execute("SELECT COUNT(*) FROM alerts WHERE status!='resolved'").fetchone()[0]
            critical = db.execute("SELECT COUNT(*) FROM alerts WHERE severity='critical' AND status!='resolved'").fetchone()[0]
            actors = db.execute("SELECT COUNT(DISTINCT actor) FROM events").fetchone()[0]
            trend = db.execute("SELECT substr(timestamp,1,10) day, COUNT(*) count FROM events GROUP BY day ORDER BY day DESC LIMIT 7").fetchall()
            mix = db.execute("SELECT severity name, COUNT(*) value FROM alerts GROUP BY severity").fetchall()
            recent = db.execute("SELECT e.*, a.id alert_id FROM events e LEFT JOIN alerts a ON a.event_id=e.id ORDER BY e.timestamp DESC LIMIT 8").fetchall()
            return jsonify({"metrics":{"events":total,"open_alerts":alerts,"critical_alerts":critical,"actors":actors},"trend":[dict(x) for x in reversed(trend)],"severity":[dict(x) for x in mix],"recent_events":[dict(x) for x in recent]})

    @app.get("/api/events")
    def events():
        limit = min(max(request.args.get("limit", 100, type=int), 1), 500)
        q = "%" + request.args.get("q", "")[:100] + "%"
        with connect() as db:
            rows = db.execute("SELECT * FROM events WHERE actor LIKE ? OR event_type LIKE ? OR resource LIKE ? ORDER BY timestamp DESC LIMIT ?", (q,q,q,limit)).fetchall()
            return jsonify([dict(x) for x in rows])

    @app.get("/api/alerts")
    def alerts():
        with connect() as db: return jsonify([dict(x) for x in db.execute("SELECT a.*,e.event_id source_event,e.actor FROM alerts a LEFT JOIN events e ON e.id=a.event_id ORDER BY a.created_at DESC")])

    @app.patch("/api/alerts/<int:alert_id>")
    def update_alert(alert_id: int):
        status = (request.get_json(silent=True) or {}).get("status")
        if status not in ("open", "acknowledged", "resolved"): return jsonify({"error":"status must be open, acknowledged, or resolved"}), 400
        with connect() as db:
            cur=db.execute("UPDATE alerts SET status=?,updated_at=? WHERE id=?",(status,now_iso(),alert_id))
            if not cur.rowcount: return jsonify({"error":"alert not found"}),404
        return jsonify({"id":alert_id,"status":status})

    @app.route("/api/incidents", methods=["GET","POST"])
    def incidents():
        if request.method == "POST":
            body=request.get_json(silent=True) or {}; title=str(body.get("title","")).strip(); severity=body.get("severity","medium"); desc=str(body.get("description", ""))
            if not title or len(title)>160 or severity not in ("low","medium","high","critical"): return jsonify({"error":"valid title and severity are required"}),400
            with connect() as db:
                cur=db.execute("INSERT INTO incidents(title,severity,description,created_at,updated_at) VALUES(?,?,?,?,?)",(title,severity,desc[:2000],now_iso(),now_iso()))
                return jsonify(dict(db.execute("SELECT * FROM incidents WHERE id=?",(cur.lastrowid,)).fetchone())),201
        with connect() as db: return jsonify([dict(x) for x in db.execute("SELECT * FROM incidents ORDER BY created_at DESC")])

    @app.patch("/api/incidents/<int:incident_id>")
    def update_incident(incident_id: int):
        body=request.get_json(silent=True) or {}; status=body.get("status")
        if status not in ("open","investigating","contained","resolved"): return jsonify({"error":"invalid incident status"}),400
        with connect() as db:
            cur=db.execute("UPDATE incidents SET status=?,updated_at=? WHERE id=?",(status,now_iso(),incident_id))
            if not cur.rowcount:return jsonify({"error":"incident not found"}),404
        return jsonify({"id":incident_id,"status":status})

    @app.post("/api/incidents/<int:incident_id>/updates")
    def add_update(incident_id: int):
        note=str((request.get_json(silent=True) or {}).get("note","")).strip()
        if not note or len(note)>2000:return jsonify({"error":"note is required (max 2000 characters)"}),400
        with connect() as db:
            if not db.execute("SELECT 1 FROM incidents WHERE id=?",(incident_id,)).fetchone(): return jsonify({"error":"incident not found"}),404
            cur=db.execute("INSERT INTO incident_updates(incident_id,note,created_at) VALUES(?,?,?)",(incident_id,note,now_iso()))
            return jsonify(dict(db.execute("SELECT * FROM incident_updates WHERE id=?",(cur.lastrowid,)).fetchone())),201

    @app.get("/api/incidents/<int:incident_id>/updates")
    def incident_updates(incident_id: int):
        with connect() as db:
            if not db.execute("SELECT 1 FROM incidents WHERE id=?",(incident_id,)).fetchone(): return jsonify({"error":"incident not found"}),404
            return jsonify([dict(x) for x in db.execute("SELECT * FROM incident_updates WHERE incident_id=? ORDER BY created_at DESC",(incident_id,))])

    @app.get("/api/rules")
    def rules():
        with connect() as db: return jsonify([dict(x) for x in db.execute("SELECT * FROM rules ORDER BY name")])

    @app.patch("/api/rules/<rule_id>")
    def toggle_rule(rule_id: str):
        enabled=(request.get_json(silent=True) or {}).get("enabled")
        if not isinstance(enabled,bool):return jsonify({"error":"enabled must be boolean"}),400
        with connect() as db:
            cur=db.execute("UPDATE rules SET enabled=? WHERE id=?",(int(enabled),rule_id))
            if not cur.rowcount:return jsonify({"error":"rule not found"}),404
        return jsonify({"id":rule_id,"enabled":enabled})

    @app.post("/api/events/import")
    def import_events():
        uploaded=request.files.get("file")
        if not uploaded:return jsonify({"error":"attach a JSON or CSV file"}),400
        raw=uploaded.read(MAX_IMPORT_BYTES+1)
        if len(raw)>MAX_IMPORT_BYTES:return jsonify({"error":"file exceeds 2 MiB limit"}),413
        try:
            if uploaded.filename.lower().endswith(".json"):
                parsed=json.loads(raw.decode("utf-8-sig")); items=parsed if isinstance(parsed,list) else parsed.get("events",[])
            elif uploaded.filename.lower().endswith(".csv"):
                items=list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))
            else:return jsonify({"error":"only .json and .csv files are supported"}),400
            if not isinstance(items,list) or not items or len(items)>5000 or not all(isinstance(x,dict) for x in items):raise ValueError("file must contain 1–5000 event objects")
            inserted,duplicates=ingest(items,"imported")
            return jsonify({"inserted":inserted,"duplicates":duplicates,"source":"imported"}),201
        except (ValueError,UnicodeDecodeError,json.JSONDecodeError) as exc:return jsonify({"error":str(exc)}),400

    @app.post("/api/demo/seed")
    def demo_seed(): return jsonify({"inserted":seed_data(),"mode":"simulated"})

    @app.post("/api/demo/reset")
    def demo_reset():
        # Preserve imported records and any incidents; remove only the demo's own data.
        with connect() as db:
            db.execute("DELETE FROM alerts WHERE event_id IN (SELECT id FROM events WHERE source='simulated')")
            cur=db.execute("DELETE FROM events WHERE source='simulated'")
            removed=cur.rowcount
        return jsonify({"removed":removed,"preserved":"imported events, incidents, and rules"})

    @app.errorhandler(413)
    def too_large(_): return jsonify({"error":"request too large"}),413
    return app


app = create_app()
if __name__ == "__main__": app.run(host="127.0.0.1", port=int(os.environ.get("PORT",5000)), debug=False)
