# Architecture and data flow

CloudSentinel runs as two local processes. Vite serves the React client on port 5173; Flask exposes the JSON API on port 5000. SQLite stores normalized security events, generated alerts, detection rules, incidents, and incident updates.

1. Demo generation or a JSON/CSV upload enters `ingest`.
2. Input fields are normalized into the common event shape and timestamps are parsed as ISO-8601.
3. SQLite inserts are parameterized and `event_id` is unique. Repeated IDs are skipped.
4. Enabled rules evaluate newly inserted events and create linked alerts.
5. API routes expose persisted data. The React views render actual API results and send status changes back to Flask.

The sample source labels distinguish `simulated` from `imported`. Neither means live cloud telemetry.
