# PhishGuard

AI-assisted phishing detection: submit a URL or email body, get a risk verdict backed by lexical heuristics, an XGBoost model, and VirusTotal threat intelligence.

- [`backend/`](backend) — FastAPI API (async scan/result/history/feedback endpoints, Supabase-backed)
- [`web/`](web) — Next.js 14 web frontend (Supabase Auth, scan submission, live result polling, history)

See each subdirectory's README for setup instructions. Run the backend on port 8000 and the web app on port 3000 (required for CORS).
