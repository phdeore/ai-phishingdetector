# PhishGuard — API

FastAPI backend for phishing detection: submits a URL or email for async analysis, combining lexical heuristics, an XGBoost model, and VirusTotal threat intelligence. Supabase (Postgres + Auth) provides persistence and per-user auth.

## Endpoints (`/api/v1`)

- `POST /scan` — submit `{"type": "url"|"email", "content": "..."}`, returns `{task_id, status}` immediately (202)
- `GET /result/{id}` — poll for the async result
- `GET /history?limit=&offset=` — paginated scan history for the authenticated user
- `POST /feedback` — `{"scan_id", "vote": "up"|"down"}` on a scan's verdict

All endpoints (except `/health/*`) require `Authorization: Bearer <supabase-jwt>`.

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # fill in VIRUSTOTAL_API_KEY + SUPABASE_* values
```

Run the SQL in [`supabase/schema.sql`](supabase/schema.sql) in your Supabase project's SQL editor (creates the `scans` and `feedback` tables + RLS policies) before starting the server.

```bash
uvicorn app.main:app --reload --port 8000
```

## Tests

```bash
pytest
```

## Structure

- `app/api/v1/routers/` — thin HTTP layer, one router per resource
- `app/services/` — detection pipeline (`scan_service.py`, `email_scanner.py`, `ml_scorer.py`, `virustotal.py`) and persistence/orchestration (`scan_orchestrator.py`, `scan_repository.py`, `feedback_service.py`)
- `app/core/` — config, Supabase client, JWT auth dependency, domain exceptions
- `app/models/` — Pydantic request/response schemas
