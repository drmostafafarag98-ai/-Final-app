-- Manual pay for Friday event days (typed by the owner per doctor per Friday): pay, transport, and who gets it.
-- Run ONCE in the clinic's Supabase SQL editor. Safe to re-run. Only adds empty columns; nothing existing is changed.
alter table public.friday_duty add column if not exists pay_amount numeric, add column if not exists transport_amount numeric, add column if not exists paid_to_name text;
alter table public.friday_duty_football add column if not exists pay_amount numeric, add column if not exists transport_amount numeric, add column if not exists paid_to_name text;
alter table public.friday_duty_football2 add column if not exists pay_amount numeric, add column if not exists transport_amount numeric, add column if not exists paid_to_name text;
notify pgrst, 'reload schema';
select 'friday_duty_pay ready';
