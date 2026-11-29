-- Manual pay for Friday event days (typed by the owner per doctor per Friday): pay, transport, and who gets it.
-- Run ONCE in the clinic's Supabase SQL editor. Safe to re-run. Only adds empty columns; nothing existing is changed.
-- Tables that do not exist yet (football / football2) are skipped.
do $$
declare t text;
begin
  foreach t in array array['friday_duty','friday_duty_football','friday_duty_football2'] loop
    if to_regclass('public.' || t) is not null then
      execute format('alter table public.%I add column if not exists pay_amount numeric, add column if not exists transport_amount numeric, add column if not exists paid_to_name text', t);
    end if;
  end loop;
end $$;
notify pgrst, 'reload schema';
select 'friday_duty_pay ready';
