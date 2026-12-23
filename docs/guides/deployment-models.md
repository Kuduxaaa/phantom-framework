# Deployment model

Phantom is a local-first workstation. It runs on the researcher's own
machine and is not deployed to a server; there is no installer for one
and no published container images. A managed service is not offered.

| | Workstation |
|---|---|
| Who it is for | one researcher on their own machine |
| How to start | [Getting started](../getting-started.md): the one-line installer, Docker Compose, or `run.py` in a copy of the repository |
| Database | SQLite in the data folder (`phantom`, `run.py`), PostgreSQL 16 in a container (Docker Compose) |
| Address | `http://127.0.0.1:5173` (`phantom`, `run.py`) or `http://127.0.0.1:3000` (Docker), this machine only |
| Sign-in | none on loopback; an [access token](../reference/access.md) when you expose it on purpose |
| Intercepting proxy | `127.0.0.1:8080` |
| Updates | `phantom update`, or pull the repository and restart; migrations run on start |
| Backups | `python -m scripts.backup` with SQLite, `pg_dump` with Docker Compose ([Backup](../reference/backup.md)) |
| Where data lives | your machine; nothing is sent to Phantom's authors |

## Why local

The browser, the proxy and the agents sit next to each other with
nothing exposed. Captured traffic, credentials and findings never leave
the machine unless you export them. The same permissions and safety
rules apply however it is started: scope, engagement rules, approvals
for agents and the export redaction policy.

## Managed

There is no hosted Phantom. A managed offering would need what Phantom
does not have yet and does not claim: separate organisations with their
own accounts and roles, isolation between customers across the database,
files, queues, credentials and logs, and an operations team responsible
for the infrastructure.
