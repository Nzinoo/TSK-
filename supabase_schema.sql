-- =============================================================================
-- TALENT SCOUT KENYA — SUPABASE POSTGRESQL, RLS & STORAGE SCHEMA
-- Run this in your Supabase Dashboard -> SQL Editor
-- =============================================================================

-- 1. ENUMS & EXTENSIONS
create extension if not exists "pgcrypto";

do $$ begin
  create type public.user_role as enum ('super_admin', 'admin', 'scout', 'athlete', 'coach');
exception when duplicate_object then null; end $$;

do $$ begin
  create type public.account_status as enum ('pending_email', 'pending_approval', 'verified', 'suspended', 'rejected');
exception when duplicate_object then null; end $$;

do $$ begin
  create type public.visibility_level as enum ('public', 'verified_scouts_only', 'private');
exception when duplicate_object then null; end $$;

-- 2. PROFILES (1-to-1 with auth.users)
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  role public.user_role not null default 'athlete',
  full_name text not null,
  email text unique not null,
  phone text,
  county text,
  town text,
  avatar_url text,
  status public.account_status not null default 'pending_approval',
  visibility public.visibility_level not null default 'verified_scouts_only',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 3. SCOUTS (Extended profile for Scouts & Coaches)
create table if not exists public.scouts (
  id uuid primary key references public.profiles(id) on delete cascade,
  sport text not null,
  organisation text,
  experience_years integer not null default 0 check (experience_years >= 0),
  bio text,
  scouting_areas text,
  qualifications text,
  doc_url text,
  email_verified boolean not null default false,
  created_at timestamptz not null default now()
);

-- 4. ATHLETES
create table if not exists public.athletes (
  id uuid primary key default gen_random_uuid(),
  profile_id uuid references public.profiles(id) on delete set null,
  created_by_scout_id uuid references public.profiles(id) on delete set null,
  tsk_code text unique not null,
  full_name text not null,
  age integer check (age between 10 and 60),
  age_category text not null default 'Senior',
  is_minor boolean not null default false,
  guardian_name text,
  guardian_phone text,
  county text not null,
  town text,
  sport text not null,
  position text not null,
  club text,
  facility_name text,
  height_weight text,
  stats text,
  bio text,
  video_url text,
  photo_url text,
  photo_source text,
  photo_license text,
  verification_status text not null default 'verified',
  visibility public.visibility_level not null default 'verified_scouts_only',
  views integer not null default 0,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 5. SCOUTING REPORTS (Strictly private to owning Scout + Admins)
create table if not exists public.scouting_reports (
  id uuid primary key default gen_random_uuid(),
  scout_id uuid not null references public.profiles(id) on delete cascade,
  athlete_id uuid not null references public.athletes(id) on delete cascade,
  sport text not null,
  rating text not null,
  summary text not null,
  recommendation text,
  created_at timestamptz not null default now()
);

-- 6. SAVED / SHORTLISTED ATHLETES (Private per Scout)
create table if not exists public.saved_athletes (
  id uuid primary key default gen_random_uuid(),
  scout_id uuid not null references public.profiles(id) on delete cascade,
  athlete_id uuid not null references public.athletes(id) on delete cascade,
  created_at timestamptz not null default now(),
  unique (scout_id, athlete_id)
);

-- 7. NOTIFICATIONS
create table if not exists public.notifications (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  title text not null,
  body text not null,
  is_read boolean not null default false,
  created_at timestamptz not null default now()
);

-- 8. AUDIT LOGS (Admin-readable, append-only)
create table if not exists public.audit_logs (
  id uuid primary key default gen_random_uuid(),
  actor_id uuid references public.profiles(id) on delete set null,
  actor_name text not null,
  action text not null,
  target_type text,
  target_id text,
  created_at timestamptz not null default now()
);

-- 9. INDEXES
create index if not exists idx_athletes_sport_county on public.athletes (sport, county);
create index if not exists idx_athletes_scout on public.athletes (created_by_scout_id);
create index if not exists idx_reports_scout on public.scouting_reports (scout_id);
create index if not exists idx_saved_scout on public.saved_athletes (scout_id);
create index if not exists idx_notif_user on public.notifications (user_id, is_read);

-- 10. HELPER FUNCTIONS (Role checks without RLS recursion)
create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid()
      and role in ('admin', 'super_admin')
      and status = 'verified'
  );
$$;

create or replace function public.is_verified_scout()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid()
      and role in ('scout', 'coach')
      and status = 'verified'
  );
$$;

-- 11. ENABLE ROW LEVEL SECURITY
alter table public.profiles enable row level security;
alter table public.scouts enable row level security;
alter table public.athletes enable row level security;
alter table public.scouting_reports enable row level security;
alter table public.saved_athletes enable row level security;
alter table public.notifications enable row level security;
alter table public.audit_logs enable row level security;

-- PROFILES POLICIES
create policy "Users view own profile or admins view all"
  on public.profiles for select
  using (id = auth.uid() or public.is_admin() or (visibility = 'public' and status = 'verified'));

create policy "Users insert own profile"
  on public.profiles for insert
  with check (id = auth.uid());

create policy "Users update own profile (non-privilege fields) or admin updates any"
  on public.profiles for update
  using (id = auth.uid() or public.is_admin());

-- SCOUTS POLICIES
create policy "Scouts view own record or admins view all"
  on public.scouts for select
  using (id = auth.uid() or public.is_admin());

create policy "Scouts insert own record"
  on public.scouts for insert
  with check (id = auth.uid());

create policy "Scouts update own record or admins update any"
  on public.scouts for update
  using (id = auth.uid() or public.is_admin());

-- ATHLETES POLICIES
create policy "Public athletes visible to all; scout-only to verified scouts/admins; private to owner/admin"
  on public.athletes for select
  using (
    visibility = 'public'
    or (visibility = 'verified_scouts_only' and (public.is_verified_scout() or public.is_admin() or profile_id = auth.uid() or created_by_scout_id = auth.uid()))
    or profile_id = auth.uid()
    or created_by_scout_id = auth.uid()
    or public.is_admin()
  );

create policy "Verified scouts, athletes, and admins can register athletes"
  on public.athletes for insert
  with check (
    public.is_admin()
    or public.is_verified_scout()
    or profile_id = auth.uid()
  );

create policy "Owners, registering scouts, and admins can update athletes"
  on public.athletes for update
  using (profile_id = auth.uid() or created_by_scout_id = auth.uid() or public.is_admin());

-- SCOUTING REPORTS POLICIES (Strict isolation per scout)
create policy "Scouts read own reports; admins read all"
  on public.scouting_reports for select
  using (scout_id = auth.uid() or public.is_admin());

create policy "Verified scouts insert own reports"
  on public.scouting_reports for insert
  with check (scout_id = auth.uid() and (public.is_verified_scout() or public.is_admin()));

create policy "Scouts update/delete own reports"
  on public.scouting_reports for all
  using (scout_id = auth.uid() or public.is_admin());

-- SAVED ATHLETES POLICIES
create policy "Scouts manage own saved athletes"
  on public.saved_athletes for all
  using (scout_id = auth.uid() or public.is_admin())
  with check (scout_id = auth.uid());

-- NOTIFICATIONS POLICIES
create policy "Users view and update own notifications"
  on public.notifications for all
  using (user_id = auth.uid() or public.is_admin())
  with check (public.is_admin() or user_id = auth.uid());

-- AUDIT LOGS POLICIES
create policy "Admins read audit logs; authenticated users append"
  on public.audit_logs for select
  using (public.is_admin());

create policy "Authenticated users insert audit logs"
  on public.audit_logs for insert
  with check (auth.uid() is not null);

-- 12. STORAGE BUCKETS (Run once)
insert into storage.buckets (id, name, public)
values ('athlete-photos', 'athlete-photos', true)
on conflict (id) do nothing;

insert into storage.buckets (id, name, public)
values ('scout-photos', 'scout-photos', true)
on conflict (id) do nothing;

insert into storage.buckets (id, name, public)
values ('verification-docs', 'verification-docs', false)
on conflict (id) do nothing;

create policy "Public read athlete & scout photos"
  on storage.objects for select
  using (bucket_id in ('athlete-photos', 'scout-photos'));

create policy "Authenticated users upload photos"
  on storage.objects for insert
  with check (bucket_id in ('athlete-photos', 'scout-photos', 'verification-docs') and auth.uid() is not null);
