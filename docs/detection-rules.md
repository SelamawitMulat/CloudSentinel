# Detection rules

Rules are deliberately transparent string/time-window checks in `backend/app.py`; each rule can be toggled through the UI or `PATCH /api/rules/<id>`.

## Repeated failed logins

Counts login/auth events for the same actor in the preceding 15 minutes and emits an alert on a failed event when the count reaches five. The count query is evaluated against persisted event history. It is a simple threshold: it does not correlate source networks, distinguish legitimate password mistakes, or model account-specific baselines.

## Privilege change

Triggers when a newly ingested event type contains `privilege`, `attach policy`, or `role elevated`. Provider vocabularies vary, so normalize source-specific event names before relying on this rule.

## Public storage exposure

Triggers when an event type includes `public` and either `bucket` or `storage`. This is a keyword signal, not a verification that an object is actually internet-accessible.

## Root console login

Triggers when the actor contains `root` and event type contains `login`. It does not know whether root use was expected or whether MFA was satisfied.

Alerts are linked to the exact event that triggered them, and repeated evaluation for that alert/rule/event tuple is idempotent. Rules can be bypassed by unrecognized event shapes; alerts are investigation leads, not confirmed compromises.
