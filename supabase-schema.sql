-- Total Hub schema. Already applied to the connected Supabase project.
create table if not exists public.accounts (
  discord_id text primary key,
  username text not null unique,
  password_hash text not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.account_preferences (
  discord_id text primary key references public.accounts(discord_id) on delete cascade,
  preferences jsonb not null default '{}'::jsonb,
  favorites jsonb not null default '[]'::jsonb,
  updated_at timestamptz not null default now()
);

alter table public.accounts enable row level security;
alter table public.account_preferences enable row level security;
