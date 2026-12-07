-- Close the day: the "Total rest" the secretary enters (cash left in the drawer after the day's expenses).
-- Safe: only adds an empty column, nothing is changed or deleted.
alter table public.daily_closings add column if not exists total_rest numeric;
notify pgrst, 'reload schema';
