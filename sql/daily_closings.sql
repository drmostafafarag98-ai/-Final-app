-- Daily close: the secretary counts the drawer at the end of the day, the app compares it with what was recorded.
-- Safe to run once. It only ADDS a new table and does not touch any existing data.
create table if not exists public.daily_closings (
  id uuid not null default gen_random_uuid() primary key,
  close_date date not null unique,
  counted_cash numeric not null,
  counted_instapay numeric,
  expected_cash numeric not null default 0,
  expected_instapay numeric not null default 0,
  expenses_cash numeric not null default 0,
  expenses_instapay numeric not null default 0,
  total_rest numeric,
  note text,
  closed_by text,
  closed_at timestamptz not null default now()
);
alter table public.daily_closings enable row level security;
grant all on public.daily_closings to service_role;

-- Already have the table? Add the Total rest column (safe, adds an empty column only):
alter table public.daily_closings add column if not exists total_rest numeric;
