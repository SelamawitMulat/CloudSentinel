# CloudSentinel — Cloud Security Monitoring & Threat Detection Lab

CloudSentinel is a local, educational security-monitoring application. It normalizes simulated or user-imported cloud-style events, applies transparent detection rules, persists the results in SQLite, and provides a React dashboard for review. **It is not connected to a cloud account and does not perform real-time cloud monitoring.**

## What’s included

- Dashboard metrics, event activity trend, severity distribution, and recent events backed by the API.
- Searchable event log and JSON/CSV import (2 MiB upload cap, at most 5,000 records per import).
- SQLite persistence, duplicate event ID handling, safe SQL parameters, and local demo seeding.
- Rule-generated alerts with acknowledge/resolve status and incident tracking with analyst notes API.
- Enable/disable controls for four documented detections.
- CORS restricted to the local Vite origin by default; no credentials or secrets in sample data.

## Architecture

```mermaid
flowchart LR
  A[Simulated seed or JSON/CSV upload] --> B[Flask normalization and validation]
  B --> C[(SQLite events)]
  B --> D[Enabled detection rules]
  D --> E[(SQLite alerts)]
  C --> F[REST API]
  E --> F
  G[(Incidents and updates)] --> F
  F <--> H[React + Vite dashboard]
```

The main implementation is in [backend/app.py](backend/app.py). It contains schema setup, normalization, ingestion, detection, and route handlers. The frontend entry is [frontend/src/App.jsx](frontend/src/App.jsx), with layout and responsive styling in [frontend/src/style.css](frontend/src/style.css).

## Requirements

- Python 3.10 or newer
- Node.js 18 or newer and npm
- Windows PowerShell / VS Code (commands below), or equivalent shells

## Run locally (Windows PowerShell)

Open two terminals in the repository root.

### Terminal 1 — backend

```powershell
cd .\backend
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python seed_data.py
python app.py
```

SQLite is created automatically at `backend/cloudsentinel.db`. Seeding is safe to repeat: it does not add the demo set again if events already exist. The API listens on `127.0.0.1:5000`.

### Terminal 2 — frontend

```powershell
cd .\frontend
npm install
npm run dev
```

Open **http://localhost:5173**. Health check: http://localhost:5000/api/health. The frontend uses `http://localhost:5000/api` by default; set `VITE_API_URL` at build/dev time if needed.

## Import logs

Use **Import logs** in the dashboard and select a `.json` or `.csv` file. JSON accepts an array of objects or `{ "events": [...] }`. CSV uses a header row. Suggested normalized fields are `event_id`, `timestamp` (ISO-8601), `event_type`, `actor`, `source_ip`, `resource`, `region`, `status`, and `details`. A few common aliases (`time`, `event_time`, `user`, `username`, `ip`, `action`) are accepted. Missing optional fields receive safe defaults. Existing `event_id` values are skipped and reported as duplicates. Imports are labelled `imported`; seed events are labelled `simulated`.

Example JSON:

```json
[{"event_id":"lab-001","timestamp":"2026-12-25T09:15:00Z","event_type":"FailedLogin","actor":"demo.user","source_ip":"203.0.113.8","resource":"console","status":"failed"}]
```

Ready-to-import examples are in [backend/data/sample_events.json](backend/data/sample_events.json) and [backend/data/sample_events.csv](backend/data/sample_events.csv). Import the JSON example to exercise the failed-login burst and privilege-change rules; import the CSV to exercise the public-storage rule. Their timestamps are fixed for reproducibility, so the events may appear outside the current dashboard trend window.

Use **Load demo data** to populate the local sample dataset. It comprises several hundred ordinary synthetic events plus a small set of intentionally suspicious synthetic events; no live systems are contacted. To clear only simulated events and their alerts, call `Invoke-RestMethod -Method Post http://localhost:5000/api/demo/reset`; imported events, incidents, and rules are preserved. Then run the seed command again.

## Detection rules

| Rule | Severity | Trigger |
|---|---|---|
| Repeated failed logins | High | Five or more failed login/auth events by one actor in a rolling 15-minute window |
| Privilege change | Critical | Event type contains `privilege`, `attach policy`, or `role elevated` |
| Public storage exposure | Critical | Event type contains `public` and `bucket` or `storage` |
| Root console login | High | Actor contains `root` and event type contains `login` |

These are illustrative rules, not a full cloud-provider parser. They can miss provider-specific event variants and may produce false positives. Detection logic and limitations are described in [docs/detection-rules.md](docs/detection-rules.md).

## API overview

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Service status and data-mode label |
| GET | `/api/dashboard` | Metrics, trend, severity mix, recent events |
| GET | `/api/events?q=&limit=` | Search / list normalized events |
| POST | `/api/events/import` | Multipart JSON or CSV import |
| GET | `/api/alerts` | List generated alerts |
| PATCH | `/api/alerts/<id>` | Set `open`, `acknowledged`, or `resolved` |
| GET / POST | `/api/incidents` | List or create an incident |
| PATCH | `/api/incidents/<id>` | Set incident status |
| POST | `/api/incidents/<id>/updates` | Add an analyst note |
| GET | `/api/incidents/<id>/updates` | List analyst notes for an incident |
| GET | `/api/rules` | List rule metadata and state |
| PATCH | `/api/rules/<id>` | Enable or disable a rule |
| POST | `/api/demo/seed` | Idempotently load simulated demo data |
| POST | `/api/demo/reset` | Remove simulated events and their alerts; preserve imported records |

## Tests and build

From the repository root:

```powershell
cd .\backend
python -m pytest -q
cd ..\frontend
npm run build
```

The test suite redirects the database path to a test SQLite file. The local app does not implement authentication, production deployment hardening, provider-specific ingestion, or a frontend test suite. Do not expose it publicly as-is.

## Security model and limitations

- Local educational use only. No authentication, authorization, cloud integration, tenant isolation, or production operational controls are implemented.
- Uploads are size-limited and parsed as JSON/CSV; values are stored as text and returned as JSON. Parameterized SQLite statements are used.
- Flask debug mode is disabled. CORS permits only `http://localhost:5173` unless `FRONTEND_ORIGIN` is explicitly changed.
- This is a rule-based lab; anomaly detection and machine-learning scores are not included.
- Sample IPs use documentation ranges (RFC 5737) and all actors/resources are synthetic.

## Screenshots and portfolio notes

Start both processes, seed the demo data, and capture the Overview, Alerts, Events, and Detection Rules screens at a desktop and mobile viewport. Add images under `docs/screenshots/` and link them here when available. When discussing the project, describe it as a local security monitoring lab, explain the normalization → detection → persistence → API → dashboard flow, and be clear about the rule limitations.

## Project layout

```text
backend/       Flask API, SQLite setup, normalization, rules, seed script, pytest
frontend/      React/Vite dashboard and responsive CSS
docs/          Architecture and detection notes
```

## Author

Portfolio project by its repository owner. Add your name and profile links here before publishing.
