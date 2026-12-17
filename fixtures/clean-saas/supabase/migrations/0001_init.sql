create table public.profiles (
  id uuid primary key references auth.users (id),
  email text,
  role text default 'user'
);

create table public.invoices (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null default auth.uid() references auth.users (id),
  amount_cents int,
  pdf_url text
);

alter table public.profiles enable row level security;
alter table public.invoices enable row level security;

create policy "profiles_owner_read"
  on public.profiles
  for select
  to authenticated
  using (auth.uid() = id);

create policy "invoices_owner_rw"
  on public.invoices
  for all
  to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);
