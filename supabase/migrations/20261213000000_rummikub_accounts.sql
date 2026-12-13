-- Accounts for the Rummikub game: a user name and password, and the games an
-- account is in. All three tables are reachable only by the rummikub-auth edge
-- function: row level security is on with no policies, and the browser roles
-- have no privileges.

create table if not exists public.rummikub_users (
  id uuid primary key default gen_random_uuid(),
  username text not null,                 -- as the player typed it; also their name in games
  username_key text not null unique,      -- lower case, so capitals do not make a new account
  salt text not null,
  hash text not null,                     -- PBKDF2-SHA256 of the password; the password is not kept
  iterations integer not null,
  failed integer not null default 0,      -- wrong passwords in a row
  locked_until timestamptz,
  created_at timestamptz not null default now()
);
alter table public.rummikub_users enable row level security;
revoke all on public.rummikub_users from anon, authenticated;
grant all on public.rummikub_users to service_role;
comment on table public.rummikub_users is
  'Rummikub accounts. Written and read only by the rummikub-auth edge function.';

-- One row per device signed in. Only the hash of the token is kept.
create table if not exists public.rummikub_sessions (
  token_hash text primary key,
  user_id uuid not null references public.rummikub_users (id) on delete cascade,
  created_at timestamptz not null default now(),
  seen_at timestamptz not null default now()
);
create index if not exists rummikub_sessions_user_idx on public.rummikub_sessions (user_id);
alter table public.rummikub_sessions enable row level security;
revoke all on public.rummikub_sessions from anon, authenticated;
grant all on public.rummikub_sessions to service_role;
comment on table public.rummikub_sessions is
  'Devices signed in to a Rummikub account. Written and read only by the rummikub-auth edge function.';

-- The games an account is in, and which seat it has in each.
create table if not exists public.rummikub_user_games (
  user_id uuid not null references public.rummikub_users (id) on delete cascade,
  code text not null,                      -- room code in rummikub_rooms
  player smallint not null check (player in (1, 2)),
  name text not null default '',
  added_at timestamptz not null default now(),
  primary key (user_id, code)
);
alter table public.rummikub_user_games enable row level security;
revoke all on public.rummikub_user_games from anon, authenticated;
grant all on public.rummikub_user_games to service_role;
comment on table public.rummikub_user_games is
  'Which Rummikub games each account is in. Written and read only by the rummikub-auth edge function.';
