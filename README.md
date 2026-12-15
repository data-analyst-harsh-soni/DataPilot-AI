# DataPilot AI — Autonomous Data Intelligence & Engineering Platform

**DataPilot AI** is a Python 3.12 + FastAPI + PostgreSQL 18 / Neon platform providing schema-aware dataset ingestion, profiling, quality validation, ML anomaly & root-cause intelligence, human-in-the-loop recommendation & remediation approvals, isolated staging execution, durable background job orchestration (`FOR UPDATE SKIP LOCKED`), alert rules & outbox notification delivery, artifact retention governance, and an integrated Vanilla JavaScript governance dashboard (`/dashboard`).

---

## Architecture Overview (Current Retained Stack)

- **Runtime & Web API**: Python `3.12.10` (`.venv`), FastAPI `0.165.0`, Uvicorn `0.55.0` ([app/main.py](app/main.py), `100` registered route/mount objects: `88` RBAC `APIRoute`s + `2` authenticated `/auth/me`, `/auth/logout` routes + `1` rate-limited `POST /auth/login` + `4` public/health `GET` routes + `4` OpenAPI/Swagger `Route`s + `1` `StaticFiles` mount), `redis==7.4.1` distributed limiter client, `pwdlib[argon2]==0.4.2` password hashing.
- **Database & ORM**: SQLAlchemy `2.1.9` + `psycopg` v3 `3.3.9`, targeting PostgreSQL 18 / Neon PostgreSQL 18.7 (`22` ORM tables, additive SQL migrations `000`–`010`, `12` immutable `BEFORE UPDATE OR DELETE` audit triggers across `6` audit tables).
- **Frontend Dashboard**: Vanilla JavaScript ES modules served from `/dashboard` ([app/frontend/index.html](app/frontend/index.html), [app/frontend/js/app.js](app/frontend/js/app.js), [app/frontend/js/views.js](app/frontend/js/views.js)) with username/password login modal (`POST /auth/login`), in-memory session token storage, and collapsed external Bearer JWT fallback.
- **Storage & Background Services**: Contained `LocalFilesystemStorageBackend` under `data/` (`8` storage roots) plus opt-in single-leader worker/scheduler/dispatcher runners (`ENABLE_BACKGROUND_WORKER`, `ENABLE_JOB_SCHEDULER`, `ENABLE_NOTIFICATION_DISPATCHER` default `false`).
- **Containers**: `Dockerfile` and `docker-compose.yml` are retained strictly as **optional** reference files; Docker Desktop is not required for local execution, CI, staging, or deployment.

---

## Quick Start (Local Development Without Docker)

1. Verify Python `3.12` `.venv` and dependencies:
   ```powershell
   .\.venv\Scripts\python.exe --version
   .\.venv\Scripts\python.exe -m pip check
   ```
2. Configure environment variables cleanly from [.env.example](.env.example) (never commit `.env` or secrets):
   - Set `APP_ENV=development` (or `staging` with `USE_STAGING_DATABASE=true` to use `STAGING_DATABASE_URL` safely without reading `DATABASE_URL`).
   - Provide `JWT_SECRET` (`>= 32` random bytes) or `JWT_PUBLIC_KEY` (`RS256`/`ES256`).
3. Bootstrap and migrate a fresh local PostgreSQL 18 database (if initializing from empty DB):
   ```powershell
   .\.venv\Scripts\python.exe -m app.core.db_bootstrap --url-env DATABASE_URL --dry-run
   .\.venv\Scripts\python.exe -m app.core.db_bootstrap --url-env DATABASE_URL
   ```
   Then run `migrations/001_*.sql` through `migrations/010_*.sql` in strict numerical order (`psql -v ON_ERROR_STOP=1`), and create the initial administrator account once:
   ```powershell
   .\.venv\Scripts\python.exe -m app.core.bootstrap_admin --username admin --email admin@example.com
   ```
4. Start the API server cleanly:
   ```powershell
   .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers --timeout-graceful-shutdown 15
   ```
5. Open `http://127.0.0.1:8000/dashboard` (or call `GET /health` and `GET /health/db`).

---

## Documentation Index

### Canonical Production & Operations Guides
1. [Deployment Guide](docs/DEPLOYMENT.md) — Python `.venv` + Uvicorn + reverse proxy topology, worker separation, and optional Docker notes.
2. [Security Hardening & Controls](docs/SECURITY.md) — JWT/RBAC (`88` protected routes + `8`-route/`1`-mount audit), SSRF, traversal, rate limiting, `pip-audit`, `bandit`, edge proxy headers, and Swagger/Host/CORS controls.
3. [Environment Setup](docs/ENVIRONMENT_SETUP.md) — Safe configuration matrix (`production` vs `staging` vs `development`) and fail-closed startup rules.
4. [Backup & Restore Guide](docs/BACKUP_RESTORE.md) — Verified logical dump/filtered PG18 restore, artifact volume drills, RPO/RTO targets, and gated Neon PITR proposal.
5. [Operations Runbook](docs/OPERATIONS_RUNBOOK.md) — Day-2 monitoring, log inspection, stale job/delivery recovery, alert triage, and incident rollback triggers.
6. [Production Deployment Checklist](docs/PRODUCTION_DEPLOYMENT_CHECKLIST.md) — Pre-deploy gates, least-privilege DB role setup, external proxy controls, and 12-step cutover sequence.
7. [Production Readiness Assessment](docs/PRODUCTION_READINESS.md) — Verified status matrix separating local PG18 + live two-worker Redis `8.0.5`, Neon staging, and pending approval items.
8. [Phase 9.9.3 Final Report](docs/FINAL_PHASE_9_9_3_REPORT.md) — Consolidated Phase 9.9.3 hardening, route audit, two-worker Redis evidence, PITR proposal, and final sign-off verdict.
9. [Phase 10 Authentication Implementation Report](docs/PHASE_10_AUTH_IMPLEMENTATION_REPORT.md) — Username/password login, Argon2id user model, admin bootstrap CLI, frontend auth UI, security audit, and validation matrix.

### Detailed Historical & Phase Reference Reports
- [API Authorization Matrix](docs/API_AUTHORIZATION_MATRIX.md)
- [Database Baseline Bootstrap](docs/DATABASE_BASELINE_BOOTSTRAP.md)
- [Baseline Project Inventory](docs/PROJECT_BASELINE_INVENTORY.md)
- [Phase 9.9.2B Live Neon Staging Report](docs/PHASE_9_9_2B_LIVE_NEON_API_REGRESSION_REPORT.md)
- [Disaster Recovery Drill Report](docs/DISASTER_RECOVERY_DRILL_REPORT.md)
