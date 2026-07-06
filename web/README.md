# PhishGuard — Web

Next.js 14 (App Router) frontend for the [PhishGuard API](../backend). Lets a user sign up/log in via Supabase Auth, submit a URL or email body for phishing analysis, poll for the result, browse scan history, and leave thumbs up/down feedback on a verdict.

## Setup

```bash
npm install
cp .env.local.example .env.local   # fill in your Supabase project URL + anon key
npm run dev
```

Requires the backend (`../backend`) running on `http://localhost:8000` — see its README for setup. The dev server must run on port 3000 (the backend's CORS allow-list is scoped to it in development).

## Stack

- Next.js 14 App Router, TypeScript, Tailwind CSS
- `@supabase/ssr` for cookie-based auth across server and client components
- No component library / state management library — plain `fetch` + React state

## Structure

- `src/lib/supabase/` — browser/server Supabase client factories + session-refresh middleware
- `src/lib/api/` — typed client for the backend's four endpoints (`scan`, `result`, `history`, `feedback`)
- `src/components/scan/`, `src/components/result/`, `src/components/history/` — feature UI, grouped by the resource they render
- `src/app/dashboard/` — the protected, authenticated part of the app
