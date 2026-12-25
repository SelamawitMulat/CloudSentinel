# Security model

The application is intended for a local portfolio demonstration. The local API binds to loopback, disables Flask debug mode, constrains CORS to the local frontend, caps request bodies at 2 MiB, caps each import to 5,000 event rows, and uses parameterized SQL. No passwords, credentials, or access tokens are included.

There is no authentication, authorization, CSRF protection for a public deployment, tenant separation, cloud integration, hardened reverse proxy, or operational audit log. Keep it local and do not put sensitive logs into the demo. Imported event text is rendered as React text (not HTML). Review and harden the system before any deployment beyond a personal local lab.
