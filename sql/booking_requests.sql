-- Waiting list for online booking: a patient asks for a time that is already booked.
-- Safe to run more than once. Adds one new table; changes no existing data.
create table if not exists public.booking_requests (
  id uuid not null default gen_random_uuid() primary key,
  created_at timestamptz default now(),
  updated_at timestamptz,
  name text,
  phone text,
  gender text,
  doctor_name text,
  doctor_email text,
  visit_label text,
  visit_type text,
  start_time timestamptz,
  end_time timestamptz,
  status text default 'waiting',   -- waiting / booked / closed
  notified_at timestamptz
);
create index if not exists booking_requests_wait_idx on public.booking_requests (status, doctor_name, start_time);
alter table public.booking_requests enable row level security;
grant all on public.booking_requests to service_role;
