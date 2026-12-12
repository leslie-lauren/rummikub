-- Turn alerts (Web Push) for the Rummikub game.
-- Both tables are reachable only by the rummikub-push edge function: row level
-- security is on with no policies, and the browser roles have no privileges.

-- One row per device per game it wants alerts for.
create table if not exists public.rummikub_push (
  sub text not null,                       -- short hash of the device's push endpoint
  code text not null,                      -- room code in rummikub_rooms
  player smallint not null check (player in (1, 2)),
  endpoint text not null,
  p256dh text not null,
  auth text not null,
  sent_version integer not null default 0, -- newest room version this device was told about
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (sub, code)
);
create index if not exists rummikub_push_code_idx on public.rummikub_push (code);
alter table public.rummikub_push enable row level security;
revoke all on public.rummikub_push from anon, authenticated;
grant all on public.rummikub_push to service_role;
comment on table public.rummikub_push is
  'Devices that asked for Rummikub turn alerts. Written and read only by the rummikub-push edge function.';

-- The key pair alerts are signed with. The function creates the single row the
-- first time it runs, so the private key never leaves the project.
create table if not exists public.rummikub_push_keys (
  id smallint primary key check (id = 1),
  public_key text not null,
  private_jwk jsonb not null,
  created_at timestamptz not null default now()
);
alter table public.rummikub_push_keys enable row level security;
revoke all on public.rummikub_push_keys from anon, authenticated;
grant all on public.rummikub_push_keys to service_role;
comment on table public.rummikub_push_keys is
  'Signing keys for Rummikub turn alerts. Read only by the rummikub-push edge function.';
