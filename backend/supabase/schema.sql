-- Schema for the phishing-detector async scan APIs.
--
-- Run this manually in the Supabase SQL editor (Project > SQL Editor) after
-- creating a project. Requires the pgcrypto extension for gen_random_uuid(),
-- which Supabase enables by default.
--
-- IMPORTANT: the backend connects with the SERVICE ROLE key (see
-- app/core/supabase.py), which bypasses Row Level Security entirely.
-- The RLS policies below are a safety net for any future direct client
-- access — they are NOT what protects these API endpoints. Every backend
-- query must explicitly filter by user_id in application code (see
-- app/services/scan_repository.py).

create table public.scans (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  scan_type text not null check (scan_type in ('url', 'email')),
  input_content text not null,
  status text not null default 'pending' check (status in ('pending', 'processing', 'complete', 'failed')),
  verdict text check (verdict in ('safe', 'suspicious', 'phishing', 'unknown')),
  risk_score double precision check (risk_score >= 0 and risk_score <= 1),
  confidence double precision check (confidence >= 0 and confidence <= 1),
  result jsonb,
  error_message text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index scans_user_id_created_at_idx on public.scans (user_id, created_at desc);
create index scans_status_idx on public.scans (status);

alter table public.scans enable row level security;

create policy "Users can view their own scans"
  on public.scans for select
  using (auth.uid() = user_id);

create policy "Users can insert their own scans"
  on public.scans for insert
  with check (auth.uid() = user_id);

-- No update/delete policy for regular users — only the service role
-- (used by the backend's background task) transitions status/writes
-- results, and the service role bypasses RLS entirely.

create or replace function public.set_updated_at()
returns trigger as $$
begin
  new.updated_at = now();
  return new;
end;
$$ language plpgsql;

create trigger scans_set_updated_at
  before update on public.scans
  for each row execute function public.set_updated_at();


create table public.feedback (
  id uuid primary key default gen_random_uuid(),
  scan_id uuid not null references public.scans(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  vote text not null check (vote in ('up', 'down')),
  created_at timestamptz not null default now(),
  unique (scan_id, user_id)
);

create index feedback_scan_id_idx on public.feedback (scan_id);

alter table public.feedback enable row level security;

create policy "Users can view their own feedback"
  on public.feedback for select
  using (auth.uid() = user_id);

create policy "Users can insert their own feedback"
  on public.feedback for insert
  with check (auth.uid() = user_id);

create policy "Users can update their own feedback"
  on public.feedback for update
  using (auth.uid() = user_id);
